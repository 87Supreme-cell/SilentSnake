#!/usr/bin/env bash
# Smoke test (dependencies.json > smoke_tests): "REST API refuses connections from
# non-127.0.0.1 addresses", plus what ADV-0042 found untested: the API's own privileges,
# ::1, the Host and session guards, and the handshake against an impostor (ADV-0034).
#
# Mirrors the real deployment (ADR-0003 decision 2). Inside one container:
#   1. as container root, copy the release capture binary and grant it CAP_NET_RAW with
#      setcap, as the admin does once with sudo;
#   2. drop to uid 1000 with capsh: nothing in the inheritable, permitted, effective or
#      ambient sets, and only CAP_NET_RAW left in the bounding set, so the binary's file
#      capability can apply when the API starts it;
#   3. run the API as that plain user and check:
#      a. the API holds no capability and no group 0; core dumps are off; the capture child
#         holds only CAP_NET_RAW                                   (ADV-0035, ADV-0043)
#      b. the handshake gives a session that serves live capture data; the long-term token
#         is not accepted as a bearer; no session -> 401           (ADV-0034)
#      c. a bad Host header -> 403                                 (DNS rebinding)
#      d. [::1]:8765 is held by the API and serves nothing         (ADV-0034 a)
#      e. nothing listens on the container's non-loopback address: curl exit 7 (refused)
#      f. --listen 0.0.0.0 is refused, with the expected reason
#      g. an impostor on 127.0.0.1:8765 fails the client's check and never receives a
#         client proof; a squatter on [::1]:8765 makes the API refuse to start
#   scripts/smoke-api.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/scripts/lib/container.sh"
tag="silentsnake-dev:$(sha256sum "$root/dev/Containerfile" | cut -c1-12)"
fail() { echo "FAIL: $*" >&2; exit 1; }
"$root/scripts/dev.sh" bash -c '
  cargo build --release --locked -q -p silentsnake-capture
  cd services && go build -trimpath -o /work/target/silentsnake-api ./api'

read -r -d '' inner <<'EOF' || true
set -u
B=/opt/silentsnake
mkdir -p "$B" && cp /work/target/silentsnake-api /work/target/release/silentsnake-capture "$B/"
chmod 0755 "$B" "$B"/*
setcap cap_net_raw=ep "$B/silentsnake-capture"
echo "filecap=$(getcap "$B/silentsnake-capture" | grep -c cap_net_raw)"
# Every capability the container gave root except CAP_NET_RAW leaves the bounding set.
exec capsh --drop=cap_setfcap,cap_setuid,cap_setgid,cap_setpcap --inh= --user=dev -- -c '
set -u
B=/opt/silentsnake
export XDG_DATA_HOME="$(mktemp -d)"; chmod 700 "$XDG_DATA_HOME"
TOK="$XDG_DATA_HOME/silentsnake/config/api-token"
handshake() { # handshake <port> -> prints the session, exit 3 if the server fails its proof
  python3 - "$TOK" "$1" <<PY
import hashlib, hmac, json, os, sys, urllib.request
key = open(sys.argv[1]).read().strip().encode()
base = "http://127.0.0.1:%s" % sys.argv[2]
cn = os.urandom(32)
c = json.load(urllib.request.urlopen(base + "/v1/auth/challenge?client_nonce=" + cn.hex(), timeout=3))
sn = bytes.fromhex(c["server_nonce"])
want = hmac.new(key, b"silentsnake.api/1 server\0" + cn + sn, hashlib.sha256).digest()
if not hmac.compare_digest(bytes.fromhex(c["server_proof"]), want):
    print("IMPOSTOR"); sys.exit(3)
cp = hmac.new(key, b"silentsnake.api/1 client\0" + sn + cn, hashlib.sha256).hexdigest()
r = urllib.request.Request(base + "/v1/auth/session",
    headers={"Authorization": "SilentSnake-HMAC nonce=%s, proof=%s" % (sn.hex(), cp)})
print(json.load(urllib.request.urlopen(r, timeout=3))["session"])
PY
}
code() { curl -s -o /dev/null -w "%{http_code}" --max-time 3 "$@"; }

"$B/silentsnake-api" --capture-bin "$B/silentsnake-capture" --interface any 2>"$XDG_DATA_HOME/api.log" &
api=$!
for i in $(seq 50); do [ -s "$TOK" ] && break; sleep 0.1; done
sleep 1.5
echo "api_alive=$(kill -0 $api 2>/dev/null && echo yes || echo no)"
echo "api_caps=$(grep -E "^Cap(Inh|Prm|Eff|Amb):" /proc/$api/status | awk "{print \$2}" | sort -u | tr "\n" " ")"
echo "api_groups=$(grep "^Groups:" /proc/$api/status | cut -d: -f2 | xargs)"
echo "api_core_limit=$(grep "^Max core file size" /proc/$api/limits | awk "{print \$5}")"
child=$(pgrep -P $api | head -n1)
echo "child_capeff=$(grep "^CapEff:" /proc/$child/status 2>/dev/null | awk "{print \$2}")"

S="$(handshake 8765)"; echo "handshake_exit=$?"
T="$(cat "$TOK")"
echo "health_session=$(code -H "Authorization: Bearer $S" http://127.0.0.1:8765/v1/health)"
echo "health_longterm_token=$(code -H "Authorization: Bearer $T" http://127.0.0.1:8765/v1/health)"
echo "health_none=$(code http://127.0.0.1:8765/v1/health)"
echo "bad_host=$(code -H "Host: evil.example:8765" -H "Authorization: Bearer $S" http://127.0.0.1:8765/v1/health)"
for i in 1 2 3; do echo smoke > /dev/udp/127.0.0.1/9; done; sleep 2
echo "running=$(curl -s -H "Authorization: Bearer $S" http://127.0.0.1:8765/v1/overview | grep -o "\"running\":[a-z]*" | cut -d: -f2)"
echo "port9_seen=$(curl -s -H "Authorization: Bearer $S" "http://127.0.0.1:8765/v1/connections?state=all&limit=500" | grep -c "\"port\":9}")"

if grep -qiE "^ *[0-9]+: 0+10+:223D 0+:0000 0A" /proc/net/tcp6 2>/dev/null; then echo "ipv6_listener=yes"
elif [ -e /proc/net/if_inet6 ] && grep -q " lo$" /proc/net/if_inet6; then echo "ipv6_listener=no"
else echo "ipv6_listener=unavailable"; fi
curl -g -s -o /dev/null --max-time 3 "http://[::1]:8765/v1/health"; echo "ipv6_curl_exit=$?"

ext="$(python3 -c "import socket; s=socket.socket(2,2); s.connect((\"192.0.2.1\",9)); print(s.getsockname()[0])" 2>/dev/null | grep -v "^127\." || true)"
echo "external_ip=${ext:-none}"
if [ -n "$ext" ]; then curl -s -o /dev/null --max-time 3 "http://$ext:8765/v1/health"; echo "external_curl_exit=$?"; fi
kill $api; wait $api 2>/dev/null

echo "wildcard_refused=$("$B/silentsnake-api" --listen 0.0.0.0:8765 2>&1 | grep -c "only 127.0.0.1 is allowed")"

# Impostor on 127.0.0.1:8765 (the API is down): it answers the challenge with a forged proof
# and records any session request, which would carry a client proof.
python3 - <<PY &
import http.server, json, os
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/v1/auth/session"):
            open(os.environ["XDG_DATA_HOME"] + "/impostor-got-proof", "w").write(self.headers.get("Authorization", ""))
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"server_nonce": os.urandom(32).hex(), "server_proof": os.urandom(32).hex()}).encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 8765), H).serve_forever()
PY
imp=$!; sleep 1
handshake 8765 >/dev/null 2>&1; echo "client_vs_impostor_exit=$?"
echo "impostor_got_proof=$([ -e "$XDG_DATA_HOME/impostor-got-proof" ] && echo yes || echo no)"
kill $imp; wait $imp 2>/dev/null

if [ "$(grep -c . /proc/net/if_inet6 2>/dev/null || echo 0)" -gt 0 ]; then
  python3 -c "import socket,time; s=socket.socket(socket.AF_INET6); s.bind((\"::1\",8765)); s.listen(); time.sleep(10)" &
  sq=$!; sleep 0.5
  timeout 5 "$B/silentsnake-api" --capture-bin "$B/silentsnake-capture" >"$XDG_DATA_HOME/squat.log" 2>&1; echo "ipv6_squat_api_exit=$?"
  echo "ipv6_squat_reason=$(grep -c "already in use" "$XDG_DATA_HOME/squat.log")"
  kill $sq 2>/dev/null; wait $sq 2>/dev/null
fi
# The checks above only print; every assertion runs on this output outside the container.
# Exit 0 so the status of a killed helper (143 from wait) is not taken for a failure.
exit 0
'
EOF

out="$(timeout 120 "$CTR" run --rm --user 0:0 --cap-drop=all \
  --cap-add=NET_RAW --cap-add=SETFCAP --cap-add=SETUID --cap-add=SETGID --cap-add=SETPCAP \
  -v "$root:/work$CTR_VOL" -w /work "$tag" bash -c "$inner")"
echo "$out"
val() { grep "^$1=" <<<"$out" | tail -n1 | cut -d= -f2-; }
[ "$(val filecap)" = 1 ] || fail "setcap did not grant CAP_NET_RAW to the capture binary"
[ "$(val api_alive)" = yes ] || fail "API did not start as a plain user"
[ "$(val api_caps)" = "0000000000000000 " ] || fail "API holds capabilities: $(val api_caps) (ADV-0035)"
grep -qw 0 <<<"$(val api_groups)" && fail "API runs with group 0 (ADV-0035)"
[ "$(val api_core_limit)" = 0 ] || fail "API core dumps not disabled (ADV-0043)"
[ "$(val child_capeff)" = 0000000000002000 ] || fail "capture child CapEff $(val child_capeff), want CAP_NET_RAW only"
[ "$(val handshake_exit)" = 0 ] || fail "handshake with the real API failed"
[ "$(val health_session)" = 200 ] || fail "API did not answer with a session"
[ "$(val health_longterm_token)" = 401 ] || fail "long-term token accepted as a bearer (ADV-0034)"
[ "$(val health_none)" = 401 ] || fail "API answered without a session"
[ "$(val bad_host)" = 403 ] || fail "bad Host header not refused"
[ "$(val running)" = true ] || fail "capture engine not running under the API"
[ "$(val port9_seen)" -ge 1 ] || fail "live loopback flow not visible through the API"
case "$(val ipv6_listener)" in
  # 52 = empty reply, 56 = reset (closed with the request unread): either way no HTTP served.
  yes) case "$(val ipv6_curl_exit)" in 52|56) ;; *) fail "[::1]:8765 answered HTTP (curl exit $(val ipv6_curl_exit), want 52 or 56)" ;; esac
       echo "ok: [::1]:8765 held by the API, no HTTP served" ;;
  no) fail "[::1]:8765 not held by the API while IPv6 loopback exists (ADV-0034 a)" ;;
  *) echo "note: no IPv6 loopback in this container; [::1] reservation not exercised" ;;
esac
if [ "$(val external_ip)" != none ]; then
  [ "$(val external_curl_exit)" = 7 ] || fail "non-loopback $(val external_ip): curl exit $(val external_curl_exit), want 7 (refused)"
  echo "ok: connection refused on non-loopback address $(val external_ip)"
else
  echo "note: container has no non-loopback IPv4 address; bind check covered by --listen refusal"
fi
[ "$(val wildcard_refused)" = 1 ] || fail "--listen 0.0.0.0 not refused for the right reason"
[ "$(val client_vs_impostor_exit)" = 3 ] || fail "client did not detect the impostor"
[ "$(val impostor_got_proof)" = no ] || fail "impostor received a client proof (ADV-0034)"
if [ -n "$(val ipv6_squat_api_exit)" ]; then
  [ "$(val ipv6_squat_api_exit)" != 0 ] && [ "$(val ipv6_squat_reason)" -ge 1 ] || fail "API started while [::1]:8765 was squatted"
fi
echo "PASS: smoke-api (no privileges, mutual handshake, 127.0.0.1 only, impostor detected)"
