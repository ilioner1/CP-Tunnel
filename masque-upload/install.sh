#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'Run as root'; exit 1; }
cd "$(dirname "$0")"
cfg=/etc/ily-masque-upload
app=/opt/ily-masque-upload
role=${1:-}
install -d -m 755 "$app"
install -d -m 700 "$cfg"

if [[ $role == outside ]]; then
  host=l.carmrkt.ir
  tls="/etc/letsencrypt/live/$host"
  systemctl is-active --quiet ily-split-exit.service
  test -n "$(ss -Hltn 'sport = :18880')"
  test -s "$tls/fullchain.pem"
  test -s "$tls/privkey.pem"
  if ! systemctl is-active --quiet ily-masque-gateway.service; then
    test -z "$(ss -Hltn 'sport = :18443')" || { echo 'TCP 18443 is occupied'; exit 1; }
  fi
  command -v openssl >/dev/null
  (
    umask 022
    python3 -m venv "$app/venv"
    "$app/venv/bin/pip" install 'websockets==15.0.1'
  )
  install -m 644 gateway.py aether_transport.py "$app/"
  [[ -s "$cfg/token" ]] || openssl rand -hex 32 > "$cfg/token"
  cat > /etc/systemd/system/ily-masque-gateway.service <<EOF
[Unit]
After=network-online.target ily-split-exit.service
Wants=network-online.target
Requires=ily-split-exit.service

[Service]
DynamicUser=yes
LoadCredential=bond-token:$cfg/token
LoadCredential=cert:$tls/fullchain.pem
LoadCredential=key:$tls/privkey.pem
ExecStart=$app/venv/bin/python -u $app/gateway.py gateway --bind 0.0.0.0 --port 18443 --origin-port 18880 --cert %d/cert --key %d/key --max-paths 500
Restart=on-failure
RestartSec=3
LimitNOFILE=16384

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable ily-masque-gateway.service
  systemctl restart ily-masque-gateway.service
  for ((i=0; i<20; i++)); do
    if systemctl is-active --quiet ily-masque-gateway.service &&
       [[ -n $(ss -Hltn 'sport = :18443') ]]; then
      echo "Gateway is ready. Read the private token with: cat $cfg/token"
      exit 0
    fi
    sleep .5
  done
  journalctl -u ily-masque-gateway.service -n 25 --no-pager
  exit 1
fi

[[ $role == iran && $# == 3 ]] || {
  echo 'Usage: install.sh outside | iran APPROVED_PEERS_FILE AETHER_BINARY'
  exit 2
}
systemctl is-active --quiet ily-split-upload.service
test -s "$2"
test -x "$3"
dropin=/etc/systemd/system/ily-split-upload.service.d/80-masque-upload.conf
if [[ -e "$dropin" ]]; then
  echo "An MASQUE override already exists: $dropin"
  exit 1
fi
relay=./aether-bond-rust
if [[ -f "$relay" ]]; then
  sha256sum -c SHA256SUMS
else
  [[ -f Cargo.toml ]] || { echo 'Packaged relay is missing. Extract the full Actions ZIP.' >&2; exit 1; }
  cargo build --release --manifest-path Cargo.toml
  relay=target/release/aether-bond-rust
fi
install -m 755 "$relay" "$app/relay"
install -m 755 "$3" "$app/aether"
install -m 644 "$2" "$app/peers"
read -rsp 'Paste the private gateway token: ' token
printf '\n'
[[ $token =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid token'; exit 1; }
printf '%s\n' "$token" > "$cfg/token"
unset token
install -d -m 755 "$(dirname "$dropin")"
rollback() {
  rm -f -- "$dropin"
  systemctl daemon-reload
  systemctl restart ily-split-upload.service
}
trap rollback EXIT
cat > "$dropin" <<EOF
[Service]
StateDirectory=ily-masque-upload
StateDirectoryMode=0700
LoadCredential=bond-token:$cfg/token
ExecStart=
ExecStart=$app/relay client --url wss://l.carmrkt.ir:18443/bond --socks-port 8880 --listen-ip 0.0.0.0 --endpoints $app/peers --aether-bin $app/aether --aether-state /var/lib/ily-masque-upload --max-paths 500 --probe-rate 40
LimitNOFILE=16384
EOF
systemctl daemon-reload
systemctl restart ily-split-upload.service
if ! timeout 45 bash -c '
  while true; do
    if openssl s_client -connect 127.0.0.1:8880 -servername l.carmrkt.ir \
      -verify_hostname l.carmrkt.ir -verify_return_error -alpn h2 -brief \
      </dev/null 2>&1 | grep -q "Verification: OK"; then
      exit 0
    fi
    sleep 1
  done
'; then
  journalctl -u ily-split-upload.service -n 25 --no-pager
  echo 'TLS check failed. Restoring the previous relay.'
  exit 1
fi
trap - EXIT
echo 'MASQUE upload relay is ready.'
