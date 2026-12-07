#!/usr/bin/env bash
set -euo pipefail
umask 077

[[ $EUID == 0 && $# -ge 1 ]] || { echo 'Usage: sudo bash install.sh outside [AETHER] | iran [PEERS] [h3|wireguard]'; exit 2; }
role=$1
app=/opt/cp-psiphon
config=/etc/cp-psiphon
systemd=/etc/systemd/system
legacy=/opt/ily-masque-upload
token=/etc/ily-masque-upload/token
cd "$(dirname "$0")"
if [[ -f SHA256SUMS ]]; then sha256sum -c SHA256SUMS; fi
[[ -x ./cp-psiphon ]] || { echo 'Extract the complete release ZIP'; exit 1; }
xray=$(command -v xray) || { echo "Xray must be available on PATH"; exit 1; }
xray=$(realpath "$xray")
[[ -x $xray && -s $token && -s $config/profiles.json ]] ||
  { echo 'Requires Xray on PATH, the existing CP token, and /etc/cp-psiphon/profiles.json'; exit 1; }

case "$role" in
  iran)
    [[ $# -le 3 ]] || exit 2
    peers=${2:-$legacy/peers}
    mode=${3:-h3}
    case "$mode" in
      h3) transport=(--aether-mode masque --aether-transport h3) ;;
      wireguard) transport=(--aether-mode wireguard) ;;
      *) echo 'Choose h3 or wireguard'; exit 2 ;;
    esac
    [[ -x $legacy/relay && -x $legacy/aether ]] ||
      { echo 'Existing CP-Tunnel MASQUE binaries are missing'; exit 1; }
    ;;
  outside)
    [[ $# -le 2 ]] || exit 2
    [[ -n ${2:-} ]] || { echo 'Provide the outside Aether binary with Psiphon support'; exit 2; }
    aether=$(realpath "$2")
    [[ -x $aether && -x $legacy/venv/bin/python && -f $legacy/gateway.py ]] ||
      { echo 'Existing CP-Tunnel gateway and outside Aether are required'; exit 1; }
    help=$("$aether" --help 2>&1)
    for flag in --psiphon-only --psiphon-region --psiphon-dir; do
      [[ $help == *"$flag"* ]] || { echo "Aether lacks $flag"; exit 1; }
    done
    ;;
  *) echo 'Choose iran or outside'; exit 2 ;;
esac

host=$(./cp-psiphon host)
countries=$(./cp-psiphon countries)
install -d -m 755 "$app"
install -d -m 700 "$config" /var/lib/cp-psiphon
exec 9>"$config/.apply.lock"
flock -n 9 || { echo 'Another install is running'; exit 1; }
stage=$(mktemp -d "$config/.apply.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
./cp-psiphon render "$role" >"$stage/xray.json"
"$xray" run -test -c "$stage/xray.json"

if [[ $role == iran ]]; then
  ./cp-psiphon peers "$peers" >"$stage/peers"
else
  cert=/etc/letsencrypt/live/$host
  test -s "$cert/fullchain.pem"
  test -s "$cert/privkey.pem"
fi

install -m 755 ./cp-psiphon "$app/cp-psiphon"
ln -sfn "$app/cp-psiphon" /usr/local/bin/cp-psiphon
ln -sfn "$xray" "$app/xray"
mv "$stage/xray.json" "$config/xray.json"
cat >"$systemd/cp-psiphon-xray.service" <<UNIT
[Unit]
Description=CP Psiphon split Xray ($role)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$app/xray run -c $config/xray.json
Restart=always
RestartSec=3
LimitNOFILE=16384
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT

if [[ $role == iran ]]; then
  mv "$stage/peers" "$config/peers"
  cat >"$systemd/cp-psiphon-relay.service" <<UNIT
[Unit]
Description=CP Psiphon IPv6 upload relay
After=network-online.target
Wants=network-online.target

[Service]
LoadCredential=bond-token:$token
StateDirectory=cp-psiphon-aether
StateDirectoryMode=0700
ExecStart=$legacy/relay client --url wss://$host:18444/bond --socks-port 18882 --listen-ip 127.0.0.1 --endpoints $config/peers --aether-bin $legacy/aether --aether-state /var/lib/cp-psiphon-aether --max-paths 20 --probe-rate 20 ${transport[*]}
Restart=always
RestartSec=3
LimitNOFILE=16384
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable cp-psiphon-relay.service cp-psiphon-xray.service
  systemctl restart cp-psiphon-relay.service cp-psiphon-xray.service
else
  ln -sfn "$aether" "$app/aether"
  cat >"$systemd/cp-psiphon-exit@.service" <<UNIT
[Unit]
Description=CP Psiphon country %i
After=network-online.target
Wants=network-online.target

[Service]
Environment=CP_PSIPHON_AETHER=$app/aether
ExecStart=$app/cp-psiphon psiphon %i
Restart=always
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
  cat >"$systemd/cp-psiphon-gateway.service" <<UNIT
[Unit]
Description=CP Psiphon upload gateway
After=network-online.target cp-psiphon-xray.service
Wants=network-online.target cp-psiphon-xray.service

[Service]
DynamicUser=true
LoadCredential=bond-token:$token
LoadCredential=cert:$cert/fullchain.pem
LoadCredential=key:$cert/privkey.pem
ExecStart=$legacy/venv/bin/python -u $legacy/gateway.py gateway --bind 0.0.0.0 --port 18444 --origin-port 18881 --cert %d/cert --key %d/key --max-paths 20
Restart=always
RestartSec=3
LimitNOFILE=16384
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  while read -r country; do
    systemctl enable --now "cp-psiphon-exit@$country.service"
  done <<<"$countries"
  systemctl enable cp-psiphon-xray.service cp-psiphon-gateway.service
  systemctl restart cp-psiphon-xray.service cp-psiphon-gateway.service
fi
systemctl is-active cp-psiphon-xray.service
