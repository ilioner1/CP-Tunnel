#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'Run as root.' >&2; exit 1; }
role=${1:-}
host=${2:-}
[[ $host =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ ]] || {
  echo 'Usage: pilot.sh outside DOMAIN [VLESS_PORT] | iran DOMAIN [PATHS] [PEERS]' >&2
  exit 1
}
bundle=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
app=/opt/cp-bond-pilot
etc=/etc/cp-bond-pilot
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$app" "$etc"
chmod 755 "$app"
chmod 700 "$etc"

case $role in
outside)
  target=${3:-443}
  [[ $target =~ ^[1-9][0-9]{0,4}$ ]] && (( target <= 65535 )) || exit 1
  tls=/etc/letsencrypt/live/$host
  test -r "$tls/fullchain.pem" && test -r "$tls/privkey.pem" || {
    echo "TLS certificate missing in $tls" >&2; exit 1;
  }
  timeout 3 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$target" || {
    echo "No TCP listener reachable at 127.0.0.1:$target" >&2; exit 1;
  }
  python=/opt/ily-masque-upload/venv/bin/python
  if ! "$python" -c 'from websockets.asyncio.server import serve' >/dev/null 2>&1; then
    python3 -c 'import sys; assert sys.version_info >= (3,11)' || {
      echo 'Python 3.11 or newer is required for the gateway.' >&2; exit 1;
    }
    ( umask 022; python3 -m venv "$app/venv"; "$app/venv/bin/pip" install 'websockets==15.0.1' )
    python="$app/venv/bin/python"
  fi
  install -m 644 "$bundle/gateway.py" "$bundle/aether_transport.py" "$app/"
  [[ -s "$etc/token" ]] || openssl rand -hex 32 > "$etc/token"
  cat >"$tmp/cp-bond-pilot-gateway.service" <<UNIT
[Unit]
Description=CP Bond pilot gateway
Wants=network-online.target
After=network-online.target

[Service]
DynamicUser=yes
LoadCredential=bond-token:$etc/token
LoadCredential=cert:$tls/fullchain.pem
LoadCredential=key:$tls/privkey.pem
ExecStart=$python -u $app/gateway.py gateway --bind 0.0.0.0 --port 18445 --origin-port $target --cert \${CREDENTIALS_DIRECTORY}/cert --key \${CREDENTIALS_DIRECTORY}/key --max-paths 32
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT
  systemd-analyze verify "$tmp/cp-bond-pilot-gateway.service"
  install -m 644 "$tmp/cp-bond-pilot-gateway.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable cp-bond-pilot-gateway.service
  systemctl restart cp-bond-pilot-gateway.service
  echo "Gateway: wss://$host:18445/bond"
  echo "Read the pairing token privately: sudo cat $etc/token"
  ;;
iran)
  paths=${3:-2}
  [[ $paths =~ ^[1-9][0-9]?$ ]] && (( paths >= 2 && paths <= 30 )) || {
    echo 'PATHS must be from 2 to 30' >&2; exit 1;
  }
  source=/etc/cp-masque-standalone
  runtime=/opt/cp-masque-standalone
  peers=${4:-$source/peers}
  peer_port=${CP_BOND_AETHER_PORT:-443}
  [[ $peer_port =~ ^[1-9][0-9]{0,4}$ ]] && (( peer_port <= 65535 )) || exit 1
  test -x "$runtime/aether" && test -x "$runtime/xray" && test -s "$source/profile"
  python3 - "$source/profile" "$peers" "$tmp" "$paths" <<'PY'
import ipaddress
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
profile, candidate_file, out, limit = sys.argv[1:]
link = urlsplit(Path(profile).read_text().strip())
query = parse_qs(link.query)
if (link.scheme != "vless" or not link.username or not link.hostname or not link.port
        or query.get("security", ["none"]) != ["none"]
        or query.get("type", ["tcp"]) not in (["tcp"], ["raw"])
        or query.get("encryption", ["none"]) != ["none"]):
    sys.exit("This pilot expects the current plain TCP VLESS profile.")
candidates = []
for raw in Path(candidate_file).read_text().splitlines():
    raw = raw.split("#", 1)[0].strip()
    if not raw:
        continue
    address = ipaddress.ip_address(raw)
    if not address.is_global or address.is_multicast:
        sys.exit("Each approved peer must be a public unicast address.")
    if str(address) not in candidates:
        candidates.append(str(address))
if not 2 <= len(candidates) <= 256:
    sys.exit("Supply a list of 2 to 256 approved WARP peers.")
print(f"{len(candidates)} distinct candidates; at most {limit} concurrent paths.")
target = Path(out)
(target / "peers").write_text("\n".join(candidates) + "\n")
(target / "xray.json").write_text(json.dumps({
    "log":{"loglevel":"warning"},
    "inbounds":[{"listen":"127.0.0.1","port":10991,"protocol":"socks","settings":{"udp":False}}],
    "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":19091,
        "users":[{"id":link.username,"encryption":"none"}]}]},
        "streamSettings":{"network":"tcp","security":"none"}}]}))
PY
  "$runtime/xray" run -test -config "$tmp/xray.json"
  if [[ ! -s "$etc/token" ]]; then
    IFS= read -rs -p 'Paste the gateway pairing token: ' token </dev/tty
    printf '\n' >&2
    [[ $token =~ ^[a-zA-Z0-9_-]{32,}$ ]] || { echo 'Invalid pairing token' >&2; exit 1; }
    printf '%s\n' "$token" > "$etc/token"
    unset token
  fi
  install -m 755 "$bundle/cp-bond-pilot" "$app/client"
  install -m 600 "$tmp/peers" "$tmp/xray.json" "$etc/"
  cat >"$tmp/cp-bond-pilot-iran.service" <<UNIT
[Unit]
Description=CP Bond pilot client and path discovery
Wants=network-online.target
After=network-online.target

[Service]
DynamicUser=yes
StateDirectory=cp-bond-pilot
StateDirectoryMode=0700
UMask=0077
LoadCredential=bond-token:$etc/token
LoadCredential=peers:$etc/peers
ExecStart=$app/client client --url wss://$host:18445/bond --endpoints \${CREDENTIALS_DIRECTORY}/peers --aether-bin $runtime/aether --aether-state /var/lib/cp-bond-pilot --aether-transport h3 --aether-port $peer_port --socks-port 19091 --listen-ip 127.0.0.1 --max-paths $paths --probe-rate 4
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT
  cat >"$tmp/cp-bond-pilot-socks.service" <<UNIT
[Unit]
Description=SOCKS5 for CP Bond pilot
After=cp-bond-pilot-iran.service
Requires=cp-bond-pilot-iran.service

[Service]
DynamicUser=yes
LoadCredential=xray:$etc/xray.json
ExecStart=$runtime/xray run -config \${CREDENTIALS_DIRECTORY}/xray
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT
  systemd-analyze verify "$tmp/cp-bond-pilot-iran.service" "$tmp/cp-bond-pilot-socks.service"
  install -m 644 "$tmp/cp-bond-pilot-iran.service" "$tmp/cp-bond-pilot-socks.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable cp-bond-pilot-iran.service cp-bond-pilot-socks.service
  systemctl restart cp-bond-pilot-iran.service cp-bond-pilot-socks.service
  printf 'Pilot SOCKS5: 127.0.0.1:10991\n'
  ;;
*) echo 'Use role outside or iran.' >&2; exit 1 ;;
esac
