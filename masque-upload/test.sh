#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")/../standalone" && pwd)"
tmp="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  rm -rf "$tmp"
}
trap cleanup EXIT
bin=$(realpath "$1")
core="$src/../masque-upload"
cd "$tmp"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=origin.example.net' -addext 'subjectAltName=DNS:origin.example.net' -keyout key.pem -out cert.pem 2>/dev/null
jq '.inbounds[0].listen="127.0.0.1" | .inbounds[0].port=18880 | .inbounds[0].streamSettings.tlsSettings.certificates=[{certificateFile:(env.PWD+"/cert.pem"),keyFile:(env.PWD+"/key.pem")}]' "$src/origin.example.json" > origin.json
jq '.log.loglevel="debug" | .outbounds[0].settings.vnext[0].address="127.0.0.2" | .outbounds[0].streamSettings.xhttpSettings.extra.downloadSettings |= (.address="127.0.0.1" | .port=18880)' "$src/client.example.json" > client.json
echo 127.0.0.1 > origins
dd if=/dev/urandom of=payload bs=1M count=4 status=none
python3 - >http.log 2>&1 <<'PY' &
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

class Handler(SimpleHTTPRequestHandler):
    def do_PUT(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        digest = sha256(body).hexdigest().encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(digest)))
        self.end_headers()
        self.wfile.write(digest)

ThreadingHTTPServer(("127.0.0.1", 18080), Handler).serve_forever()
PY
pids+=("$!")
xray run -c origin.json >origin.log 2>&1 & pids+=("$!")
export BOND_TOKEN=integration_test_12345678901234567890123456
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' -keyout gw.key -out gw.pem 2>/dev/null
PYTHONPATH="$core${PYTHONPATH:+:$PYTHONPATH}" python3 -c 'import logging, runpy, sys
logging.basicConfig(level=logging.DEBUG)
runpy.run_path(sys.argv.pop(1), run_name="__main__")' "$core/gateway.py" gateway --bind 127.0.0.1 --port 18443 --origin-port 18880 --cert gw.pem --key gw.key --max-paths 500 >gw.log 2>&1 & pids+=("$!")
printf '162.159.199.230\n2606:4700:103::1\n' > peers
{ echo '#!/usr/bin/env python3'; cat "$core/mock.py"; } >mock
chmod +x mock
"$bin" client --url wss://localhost:18443/bond --ca-file gw.pem --aether-bin "$PWD/mock" --aether-state "$PWD/state" --endpoints peers --socks-port 8880 --listen-ip 127.0.0.2 --probe-rate 50 --max-paths 500 >relay.log 2>&1 & relay=$!; pids+=("$relay")
for i in {1..100}; do grep -q 'active=2' relay.log && break; sleep .2; done
grep 'active=2' relay.log || { cat gw.log relay.log; exit 1; }
# Before the Xray client starts, require repeated one-second padded keepalives on the open paths.
for i in {1..25}; do
  [[ $(grep -c '< PING .*96 bytes\]' gw.log) -ge 5 &&
     $(grep -c '> PONG .*96 bytes\]' gw.log) -ge 5 ]] && break
  sleep .2
done
[[ $(grep -c '< PING .*96 bytes\]' gw.log) -ge 5 &&
   $(grep -c '> PONG .*96 bytes\]' gw.log) -ge 5 ]] ||
  { cat gw.log relay.log; exit 1; }
SSL_CERT_FILE="$PWD/cert.pem" xray run -c client.json >client.log 2>&1 & client=$!; pids+=("$client")
for i in {1..15}; do
  if curl -fsS --noproxy '' --proxy socks5h://127.0.0.1:10808 --max-time 5 http://127.0.0.1:18080/payload -o received && cmp payload received; then break; fi
  sleep 0.4
done
cmp payload received || { cat client.log origin.log relay.log gw.log; exit 1; }
expected=$(sha256sum payload | cut -d ' ' -f1)
curl -fsS --noproxy '' --proxy socks5h://127.0.0.1:10808 --max-time 25 --limit-rate 1M \
  -T payload http://127.0.0.1:18080/upload >digest &
upload=$!; pids+=("$upload")
sleep 1
kill -0 "$upload"
pkill -TERM -P "$relay" -f -- '--ip v4'
for i in {1..40}; do
  [[ $(grep -c '^Path online 162.159.199.230 ' relay.log) -ge 2 ]] && break
  sleep .1
done
[[ $(grep -c '^Path online 162.159.199.230 ' relay.log) -ge 2 ]] ||
  { cat relay.log gw.log; exit 1; }
wait "$upload" || { cat client.log origin.log relay.log gw.log; exit 1; }
[[ $(cat digest) == "$expected" ]]
