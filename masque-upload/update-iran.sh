#!/usr/bin/env bash
set -euo pipefail
umask 077

[[ $EUID == 0 ]] || { echo 'Run as root' >&2; exit 1; }
cd "$(dirname "$0")"
app=/opt/ily-masque-upload
relay=$app/relay
unit=ily-split-upload.service

systemctl is-active --quiet "$unit" || { echo "Expected $unit to be active" >&2; exit 1; }
[[ -x "$relay" ]] || { echo "Existing MASQUE relay not found: $relay" >&2; exit 1; }
systemctl show --property=ExecStart --value "$unit" | grep -F "$relay client " >/dev/null ||
  { echo "The active unit is not configured to use $relay" >&2; exit 1; }

exec 9>"$app/.relay-update.lock"
flock -n 9 || { echo 'An update is already running' >&2; exit 1; }

if (( $# > 1 )) || [[ $# == 1 && $1 != rollback ]]; then
  echo 'Usage: update-iran.sh [rollback]' >&2
  exit 2
fi
if [[ ${1:-} == rollback ]]; then
  candidate=$app/relay.previous
else
  sha256sum -c SHA256SUMS
  candidate=./aether-bond-rust
fi
[[ -s "$candidate" ]] || { echo "Relay binary missing: $candidate" >&2; exit 1; }
if cmp -s -- "$candidate" "$relay"; then
  echo 'This relay binary is already installed.'
  exit 0
fi

work=$(mktemp -d "$app/.relay-update.XXXXXX")
swapped=0
cleanup() {
  local status=$?
  if (( swapped )); then
    echo 'Restoring the previous relay binary.' >&2
    if ! mv -f -- "$work/original" "$relay"; then
      echo "Could not restore $relay; backup is at $work/original" >&2
      exit 1
    fi
    systemctl restart "$unit" || echo "Could not restart $unit" >&2
  fi
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

install -m 755 "$candidate" "$work/relay"
"$work/relay" client --help >/dev/null
cp -p -- "$relay" "$work/original"
swapped=1
mv -f -- "$work/relay" "$relay"
systemctl restart "$unit"

if ! timeout 60 bash -c '
  until systemctl is-active --quiet ily-split-upload.service &&
    timeout 5 openssl s_client -connect 127.0.0.1:8880 -servername l.carmrkt.ir \
      -verify_hostname l.carmrkt.ir -verify_return_error -alpn h2 -brief \
      </dev/null 2>&1 | grep -q "Verification: OK"; do
    sleep 1
  done
'; then
  journalctl -u "$unit" -n 25 --no-pager
  exit 1
fi

cp -p -- "$work/original" "$work/previous"
mv -f -- "$work/previous" "$app/relay.previous"
swapped=0
echo 'MASQUE upload relay is ready.'
