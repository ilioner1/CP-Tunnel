# MASQUE upload backhaul

This update pairs the existing Iran upload listener on TCP 8880 with an
authenticated gateway on outside TCP 18443. The gateway forwards streams to
the existing outside XHTTP listener on TCP 18880. Client downloads still dial
the XHTTP listener directly. The client split profile and domains are unchanged.

The client uses the operator-supplied list of approved MASQUE peers, checking
at most 40 per second with at most 50 connection attempts in flight and 500
active paths. Upload data rotates through available paths using the queue-aware
scheduler from Aether Bond, alternating IPv4 and IPv6 when both are available. Both the Rust client and Python gateway
are based on ilioner1/masque-socks-relay's split-upload-v1.

On the outside server, install Python venv support and start the gateway:

```sh
sudo apt-get install -y python3-venv
sudo bash masque-upload/install.sh outside
sudo cat /etc/ily-masque-upload/token
```

From the extracted Actions package, use `sudo bash install.sh outside` instead.

Allow TCP 18443 from the MASQUE egress in the host and provider firewalls.
Keep outside TCP 18880 reachable by clients and Iran TCP 8880 reachable by clients.
The gateway uses the Let's Encrypt certificate for l.carmrkt.ir. Restart
ily-masque-gateway.service after renewing that certificate.

## نصب روی ایران با باینری آماده

[فایل ZIP نصب آفلاین برای Linux AMD64](https://github.com/ilioner1/CP-Tunnel/releases/download/masque-upload-offline-v4/masque-upload-linux-amd64.zip) را بگیرید. فایل ZIP را به `/root` روی سرور
ایران منتقل کنید. بسته روی Ubuntu 24.04 x86_64 ساخته می‌شود و نصب آن روی
سرور ایران به Cargo یا دسترسی به GitHub و crates.io نیاز ندارد.

پیش‌نیازها روی ایران شامل Bash، systemd، OpenSSL، گواهی‌های ریشهٔ سیستم،
`unzip`، سرویس فعال `ily-split-upload.service`، باینری معتبر Aether در
`/root/aether` و فهرست خصوصی IPهای مجاز در `/root/masque-peers.txt` هستند.
در فهرست، هر IPv4 یا IPv6 را در یک خط قرار دهید.

```bash
sudo bash <<'BASH'
set -e
work=$(mktemp -d /root/masque-install.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
unzip -q /root/masque-upload-linux-amd64.zip -d "$work"
cd "$work"
sha256sum -c SHA256SUMS
bash install.sh iran /root/masque-peers.txt /root/aether </dev/tty
BASH
```

وقتی نصاب توکن خواست، توکن خصوصی گیت‌وی خارج را در همان ترمینال وارد کنید.
پیام `MASQUE upload relay is ready.` یعنی تست TLS از مسیر رلهٔ ایران موفق
بوده. در صورت خطای تست، نصاب مسیر قبلی را برمی‌گرداند.

برای دیدن وضعیت سرویس و پورت ایران اجرا کنید:

```bash
sudo systemctl is-active ily-split-upload.service
sudo ss -ltnp 'sport = :8880'
```

## به‌روزرسانی نصب موجود روی ایران

نسخهٔ v4 هر مسیر آماده را حتی در زمان بیکاری با یک رفت‌وبرگشت WebSocket
۹۶ بایتی هر ۸ ثانیه فعال نگه می‌دارد. در ۵۰۰ مسیر، مجموع فریم‌های رفت و برگشت
حدود ۱٫۰۸ گیگابایت در روز است. سربار TLS، MASQUE، پینگ گیت‌وی و اتصال مجدد
جداگانه محاسبه می‌شود. زمان‌سنج هر مسیر جداست و زمان‌بندی ترافیک واقعی همان موتور
فعلی را به کار می‌گیرد.

از داخل پوشهٔ استخراج‌شدهٔ بستهٔ v4، دستور زیر را اجرا کنید. این دستور باینری
رلهٔ ایران را عوض می‌کند و با تست TLS روی پورت ۸۸۸۰ صحت مسیر را بررسی می‌کند.
اگر تست خطا بدهد، باینری قبلی برمی‌گردد. اطلاعات گیت‌وی، لیست IP و تنظیمات
دانلود برای این به‌روزرسانی نیاز به تغییر ندارند.

```bash
sudo bash update-iran.sh
```

برای برگشت دستی به باینری قبلی از همین پوشه اجرا کنید:

```bash
sudo bash update-iran.sh rollback
```

## Build from source

When running from a source checkout on Iran, use a current Cargo toolchain,
build essentials, OpenSSL development headers, a trusted Linux Aether binary,
and the private list of authorized peers:

```sh
sudo apt-get install -y build-essential pkg-config libssl-dev
sudo --preserve-env=PATH bash masque-upload/install.sh iran /root/masque-peers.txt /root/aether
```

The installer asks for the private gateway token and verifies the TLS connection
through the new relay. It restores the prior relay if that check fails.
To return to the former route manually on Iran:

```sh
sudo rm /etc/systemd/system/ily-split-upload.service.d/80-masque-upload.conf
sudo systemctl daemon-reload
sudo systemctl restart ily-split-upload.service
```
