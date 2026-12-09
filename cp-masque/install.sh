#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( EUID != 0 )); then
    echo 'Run with sudo or as root.' >&2
    exit 1
fi
if [[ $(uname -m) != x86_64 ]] || [[ ! -d /run/systemd/system ]]; then
    echo 'This package requires Linux amd64 with a running systemd.' >&2
    exit 1
fi
for tool in curl unzip tar sha256sum flock systemctl; do
    command -v "$tool" >/dev/null || { echo "Install $tool before continuing." >&2; exit 1; }
done

bundle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app=/opt/cp-masque-standalone
etc=/etc/cp-masque-standalone
unit=cp-masque-standalone.service
port=${CP_MASQUE_SOCKS_PORT:-10990}
transport=${CP_MASQUE_TRANSPORT:-auto}
paths=${CP_MASQUE_PATHS:-4}
profile="$etc/profile"
[[ $port =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || { echo 'Invalid SOCKS port.' >&2; exit 1; }
case "$transport" in auto|h2|h3) ;; *) echo 'Invalid MASQUE transport.' >&2; exit 1;; esac
[[ $paths =~ ^[1-9][0-9]?$ ]] && (( paths <= 30 )) || { echo 'CP_MASQUE_PATHS must be 1 to 30.' >&2; exit 1; }
(( $# <= 1 )) || { echo 'Usage: install.sh [path-to-profile]' >&2; exit 1; }

exec 9>/run/lock/cp-masque-standalone.install.lock
flock -n 9 || { echo 'An installation is already running.' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if (( $# == 1 )); then
    install -m 0600 -- "$1" "$work/profile"
elif [[ -s $profile ]]; then
    install -m 0600 -- "$profile" "$work/profile"
else
    printf 'Paste one VLESS, Shadowsocks, or Hysteria2 share link and press Enter: ' >&2
    IFS= read -rs link </dev/tty
    printf '\n' >&2
    printf '%s\n' "$link" > "$work/profile"
    unset link
fi

peers="$bundle/peers"
if [[ -n ${CP_MASQUE_PEERS:-} ]]; then
    peers=$CP_MASQUE_PEERS
elif [[ -s $etc/peers ]]; then
    awk '!seen[$0]++' "$bundle/peers" "$etc/peers" > "$work/peers"
    peers="$work/peers"
fi
"$bundle/cp-masque" "$work/profile" --validate --peers "$peers" --paths "$paths" --discover

fetch() {
    local url=$1 hash=$2 filename=$3
    printf 'Checking %s\n' "$filename"
    if [[ -n ${CP_MASQUE_CACHE_DIR:-} && -f $CP_MASQUE_CACHE_DIR/$filename ]]; then
        cp -- "$CP_MASQUE_CACHE_DIR/$filename" "$work/$filename"
    else
        curl -fL --retry 2 --connect-timeout 15 --max-time 600 "$url" -o "$work/$filename"
    fi
    printf '%s  %s\n' "$hash" "$work/$filename" | sha256sum -c -
}

fetch 'https://github.com/patterniha/Aether/releases/download/v2.4.0/aether-linux-x86_64-musl.tar.gz' \
    '35d56f3a30976da825c5fc0725eb76817e430182925b194284912bbbec98aa06' 'aether-linux-x86_64-musl.tar.gz'
fetch 'https://github.com/XTLS/Xray-core/releases/download/v25.12.8/Xray-linux-64.zip' \
    '97f20fed49750c24fc389c2946549ba2a374907e07e9adb2ce75799dd80088d9' 'Xray-linux-64.zip'
fetch 'https://github.com/SagerNet/sing-box/releases/download/v1.12.10/sing-box-1.12.10-linux-amd64.tar.gz' \
    '4b4dc09818bebaeb88c14e7e499984f0f77361e962ce19b20037703d6b307608' 'sing-box-1.12.10-linux-amd64.tar.gz'

tar -xzf "$work/aether-linux-x86_64-musl.tar.gz" -C "$work" aether
unzip -q "$work/Xray-linux-64.zip" xray geoip.dat geosite.dat -d "$work"
tar -xzf "$work/sing-box-1.12.10-linux-amd64.tar.gz" -C "$work" --strip-components=1 sing-box-1.12.10-linux-amd64/sing-box
"$work/aether" --help >/dev/null
"$work/xray" version >/dev/null
"$work/sing-box" version >/dev/null

install -d -m 0755 "$app"
install -d -m 0700 "$etc"
install -m 0755 "$bundle/cp-masque" "$work/aether" "$work/xray" "$work/sing-box" "$app/"
install -m 0644 "$work/geoip.dat" "$work/geosite.dat" "$app/"
install -m 0600 "$work/profile" "$profile"
[[ $peers == "$etc/peers" ]] || install -m 0600 "$peers" "$etc/peers"

cat > "$work/$unit" <<UNIT
[Unit]
Description=CP MASQUE standalone SOCKS5
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=cp-masque-standalone
StateDirectoryMode=0700
UMask=0077
LoadCredential=profile:$profile
LoadCredential=peers:$etc/peers
Environment=XRAY_LOCATION_ASSET=$app
ExecStart=$app/cp-masque \${CREDENTIALS_DIRECTORY}/profile --peers \${CREDENTIALS_DIRECTORY}/peers --aether $app/aether --xray $app/xray --sing-box $app/sing-box --state /var/lib/cp-masque-standalone --listen 127.0.0.1:$port --transport $transport --paths $paths --discover
Restart=on-failure
RestartSec=5s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
UNIT

install -m 0644 "$work/$unit" "/etc/systemd/system/$unit"
systemctl daemon-reload
systemctl enable "$unit"
systemctl restart "$unit"
printf 'SOCKS5 address: 127.0.0.1:%s\n' "$port"
printf 'Watch for a ready path: journalctl -u %s -f\n' "$unit"
