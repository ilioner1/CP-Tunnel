# CP MASQUE Standalone

نسخهٔ Rust برای راه‌اندازی SOCKS5 روی یک سرور لینوکس amd64 با systemd. نصاب باینری‌های رسمی و پین‌شدهٔ Aether، Xray و sing-box را می‌گیرد، هششان را بررسی می‌کند و یک سرویس مستقل می‌سازد. لیست اولیهٔ IPهای Cloudflare WARP داخل بسته است. Aether روی همین سرور state و هویت خودش را ایجاد می‌کند.

## نصب روی سرور ایران

```bash
base=https://github.com/ilioner1/CP-Tunnel/releases/download/cp-masque-v0.2.5
work=$(mktemp -d)
cd "$work" &&
curl -fLO "$base/cp-masque-linux-amd64.tar.gz" &&
curl -fLO "$base/SHA256SUMS" &&
sha256sum -c SHA256SUMS &&
tar -xzf cp-masque-linux-amd64.tar.gz &&
sudo bash install.sh
```

در اولین نصب، لینک را وقتی نصاب درخواست کرد پیست کنید. حروف روی صفحه نمایش داده نمی‌شوند. نصاب به‌صورت پیش‌فرض روی `127.0.0.1:10990` گوش می‌دهد. برای تغییر پروفایل یا وارد کردن JSON، فایل ورودی را با دسترسی خصوصی ذخیره کنید و `sudo bash install.sh /path/to/profile` را اجرا کنید. فایل `/etc/cp-masque-standalone/profile` اطلاعات ورود کانفیگ را دارد.

### کانفیگ‌های قابل استفاده

- لینک سادهٔ `vless://` با TCP و `security=none`، یا لینک سادهٔ `ss://` بدون پلاگین.
- خروجی JSON هستهٔ Xray برای VLESS، VMess، Shadowsocks، Trojan، SOCKS و HTTP با حامل TCP. برای PattN خروجی Xray JSON بگیرید. برای فایل چندخروجی، یک outbound موردنظر را به عنوان JSON جداگانه بدهید.
- لینک `hysteria2://` یا `hy2://` با یک پورت و TLS. گزینه‌های SNI، ALPN، `security=tls`، `insecure` و Salamander پشتیبانی می‌شوند. Hysteria2 با sing-box اجرا و UDP آن از SOCKS داخلی Aether عبور می‌کند. Port hopping و گزینه‌های ناشناخته در لینک در این نسخه پذیرفته نمی‌شوند.

IPv6 سالم اولویت دارد. وقتی هیچ IPv6 سالمی در دسترس نباشد مسیر IPv4 سالم استفاده می‌شود. هر peer اول با H3 روی UDP آزمایش می‌شود و اگر مسیر آماده نشود، H2 روی TCP هم آزمایش می‌شود. هر اتصال SOCKS5 ورودی از یکی از مسیرهای سالم عبور می‌کند. خروجی پنل TCP CONNECT است. برای فعال کردن فقط یکی از حامل‌ها، نصاب را با `sudo CP_MASQUE_TRANSPORT=h2 bash install.sh` یا `sudo CP_MASQUE_TRANSPORT=h3 bash install.sh` اجرا کنید.

نصب پیش‌فرض در هر خانواده تا چهار نشانی ثابت را به‌علاوهٔ یک مسیر با انتخاب خودکار Aether آزمایش می‌کند. مسیر خودکار با برچسب `auto-v4` یا `auto-v6` در لاگ سرویس دیده می‌شود. مقصد VLESS فقط پس از موفقیت مسیر MASQUE قابل دسترسی است. فایل‌های `core.log` و `previous.log` در پوشهٔ هر مسیر وضعیت اجرای فعلی و اجرای قبلی Aether را نشان می‌دهند. نصب دوباره پروفایل و لیست peerهای ذخیره‌شده را نگه می‌دارد.

در نسخهٔ ۰٫۲٫۵، انتخاب مسیر برای اتصال‌های تازه بر اساس نرخ بایت‌های مشاهده‌شده از ترافیک واقعی و تعداد اتصال‌های فعال هر مسیر وزن می‌گیرد. سرعت آپلود و دانلود جدا ثبت می‌شود. هر جریان TCP روی مسیر انتخاب‌شده باقی می‌ماند. مقصد همان سرور داخل کانفیگ است و برای این حالت رلهٔ جدا نصب نمی‌شود.

برای افزایش ظرفیت، فهرست IPهای تأییدشده را به نصاب بدهید. سقف ۳۰ شامل مسیرهای ثابت و خودکار باهم است. تعداد واقعی مسیرهای سالم را لاگ نشان می‌دهد.

```bash
sudo CP_MASQUE_PATHS=30 CP_MASQUE_PEERS=/root/approved-warp-peers.txt bash install.sh
```

## تست و اوتباند سنایی

```bash
journalctl -u cp-masque-standalone.service -f
curl --noproxy '' --proxy socks5h://127.0.0.1:10990 --max-time 15 https://example.com/
```

بعد از `ready` در لاگ، در پنل روی همین میزبان و فضای شبکه، پروتکل `socks`، آدرس `127.0.0.1` و پورت `10990` را بگذارید. احراز هویت روی سوکت محلی خاموش است. اگر پنل روی میزبان دیگری است، این فوروارد را روی سرور پنل اجرا کنید:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:10990:127.0.0.1:10990 USER@IRAN_HOST
```

اگر Xray پنل داخل کانتینر است، فوروارد باید از فضای شبکهٔ همان Xray قابل دسترسی باشد. اگر پورت میزبان قبلاً استفاده می‌شود، `CP_MASQUE_SOCKS_PORT` را هنگام اجرای نصاب تنظیم کنید.

## وابستگی‌ها

نصاب به Aether از [نسخهٔ Aether بسته‌بندی‌شده در PattN](https://github.com/patterniha/Aether/releases/tag/v2.4.0)، [Xray-core](https://github.com/XTLS/Xray-core/releases/tag/v25.12.8) و [sing-box](https://github.com/SagerNet/sing-box/releases/tag/v1.12.10) نیاز دارد و مستقیماً از انتشارهای رسمی دریافتشان می‌کند. برای نصب بدون دانلود روی سرور، آرشیوهای رسمی را قبلاً در یک پوشه قرار دهید و مسیر آن را با `sudo CP_MASQUE_CACHE_DIR=/path/to/archives bash install.sh` بدهید. فایل peers موجود را می‌توان در `/etc/cp-masque-standalone/peers` تغییر داد.

```bash
cargo test --locked
cargo build --release --locked
```
