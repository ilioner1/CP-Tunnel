#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  rm -rf "$tmp"
}
trap cleanup EXIT
cd "$tmp"
rustc --edition 2021 --test "$src/relay.rs" -o tests
./tests
rustc --edition 2021 -O "$src/relay.rs" -o split-relay
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=origin.example.net' -addext 'subjectAltName=DNS:origin.example.net' -keyout key.pem -out cert.pem 2>/dev/null
jq '.inbounds[0].listen="127.0.0.1" | .inbounds[0].streamSettings.tlsSettings.certificates=[{certificateFile:(env.PWD+"/cert.pem"),keyFile:(env.PWD+"/key.pem")}]' "$src/origin.example.json" > origin.json
jq '.log.loglevel="debug" | .outbounds[0].settings.vnext[0].address="127.0.0.2" | .outbounds[0].streamSettings.xhttpSettings.extra.downloadSettings.address="127.0.0.1"' "$src/client.example.json" > client.json
echo 127.0.0.1 > origins
dd if=/dev/urandom of=payload bs=1M count=4 status=none
python3 -m http.server 18080 --bind 127.0.0.1 >http.log 2>&1 & pids+=("$!")
xray run -c origin.json >origin.log 2>&1 & pids+=("$!")
./split-relay 127.0.0.2:8880 origins >relay.log 2>&1 & pids+=("$!")
SSL_CERT_FILE="$PWD/cert.pem" xray run -c client.json >client.log 2>&1 & client=$!; pids+=("$client")
for i in {1..15}; do
  if curl -fsS --noproxy '' --proxy socks5h://127.0.0.1:10808 --max-time 5 http://127.0.0.1:18080/payload -o received && cmp payload received; then break; fi
  sleep 0.4
done
cmp payload received || { cat client.log origin.log relay.log; exit 1; }
kill "$client"
for i in {1..30}; do grep -q 'closed up_bytes=' relay.log && break; sleep 0.2; done
awk -F'[= ]' '/closed up_bytes=/{up+=$3; down+=$5} END{print "relay bytes", up, down; exit !(up>0 && down<524288)}' relay.log
