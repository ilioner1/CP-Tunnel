#!/usr/bin/env bash
set -euo pipefail
program=$(realpath "$1")
relay=$(realpath "$2")
cp_upload=$(cd "$(dirname "$0")/../masque-upload" && pwd)
work=$(mktemp -d)
cd "$work"
pids=()
cleanup() {
  status=$?
  if (( status != 0 )); then cat ./*.log >&2 || true; fi
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  rm -rf -- "$work"
}
trap cleanup EXIT

export CP_PSIPHON_PROFILES="$work/profiles.json"
export CREDENTIALS_DIRECTORY="$work"
export BOND_TOKEN=integration_test_12345678901234567890123456
"$program" init origin.example.net
jq '.profiles |= .[:2]' profiles.json > small.json
mv small.json profiles.json
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost' -keyout privkey.pem -out fullchain.pem 2>/dev/null
"$program" render outside >outside.json
"$program" render iran | jq '
  .outbounds[].streamSettings |= (
    .tlsSettings.serverName="localhost" |
    .xhttpSettings.extra.downloadSettings.address="127.0.0.1" |
    .xhttpSettings.extra.downloadSettings.tlsSettings.serverName="localhost"
  )' >iran.json
xray run -test -c outside.json
xray run -test -c iran.json

python3 - >psiphon.log 2>&1 <<'PY' &
import asyncio
import hashlib

async def respond(reader, writer, country):
    try:
        version, count = await reader.readexactly(2)
        assert version == 5 and 0 in await reader.readexactly(count)
        writer.write(b"\x05\x00")
        await writer.drain()
        version, command, _, address_type = await reader.readexactly(4)
        assert (version, command) == (5, 1)
        if address_type == 3:
            length = (await reader.readexactly(1))[0]
        else:
            length = {1: 4, 4: 16}[address_type]
        await reader.readexactly(length + 2)
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        headers = await reader.readuntil(b"\r\n\r\n")
        size = next(int(line.split(b":", 1)[1]) for line in headers.splitlines()
                    if line.lower().startswith(b"content-length:"))
        payload = await reader.readexactly(size)
        body = country.encode() + b":" + hashlib.sha256(payload).hexdigest().encode()
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                     str(len(body)).encode() + b"\r\n\r\n" + body)
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()

async def main():
    async with await asyncio.start_server(lambda r, w: respond(r, w, "AT"), "127.0.0.1", 22001) as at:
        async with await asyncio.start_server(lambda r, w: respond(r, w, "BE"), "127.0.0.1", 22002) as be:
            await asyncio.gather(at.serve_forever(), be.serve_forever())

asyncio.run(main())
PY
pids+=("$!")
xray run -c outside.json >outside.log 2>&1 & pids+=("$!")
SSL_CERT_FILE="$work/fullchain.pem" xray run -c iran.json >iran.log 2>&1 & pids+=("$!")
python3 "$cp_upload/gateway.py" gateway --bind 127.0.0.1 --port 18444 \
  --origin-port 18881 --cert fullchain.pem --key privkey.pem --max-paths 20 >gateway.log 2>&1 & pids+=("$!")
{ echo '#!/usr/bin/env python3'; cat "$cp_upload/mock.py"; } >aether
chmod +x aether
printf '127.0.0.1\n2606:4700:103::1\n2606:4700:103::1\n' >input
"$program" peers input >peers
[[ $(cat peers) == '2606:4700:103::1' ]]
"$relay" client --url wss://localhost:18444/bond --listen-ip 127.0.0.1 --socks-port 18882 \
  --endpoints peers --aether-bin "$work/aether" --aether-state "$work/state" \
  --aether-mode masque --aether-transport h3 --max-paths 20 --ca-file fullchain.pem >relay.log 2>&1 & pids+=("$!")
for i in {1..60}; do grep -q 'active=1 ipv4=0 ipv6=1' relay.log && break; sleep .2; done
grep -q 'active=1 ipv4=0 ipv6=1' relay.log
dd if=/dev/urandom of=payload bs=1M count=1 status=none
digest=$(sha256sum payload | cut -d ' ' -f 1)
for pair in 21001:AT 21002:BE; do
  data=$(curl --noproxy '' --proxy "socks5h://127.0.0.1:${pair%:*}" -fsS --max-time 20 \
    -T payload http://egress.example.net/upload)
  [[ $data == "${pair#*:}:$digest" ]]
done
kill "${pids[0]}"
if curl --noproxy '' --proxy socks5h://127.0.0.1:21001 -fsS --max-time 5 \
    -T payload http://egress.example.net/upload; then
  echo 'A country unexpectedly succeeded without its SOCKS backend' >&2
  exit 1
fi
