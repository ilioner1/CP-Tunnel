#!/usr/bin/env bash
set -euo pipefail

resources=$1/V2rayNG/app/src/main/res
logo=$2
test -d "$resources/drawable-nodpi"
test -s "$logo"

find "$resources" -type f \( -name 'ic_launcher*.png' -o -name 'ic_banner*.png' -o -name 'ic_pattng_logo.png' -o -name 'ic_stat_*.png' \) -delete
install -m 0644 "$logo" "$resources/drawable-nodpi/ic_neong_logo.webp"
