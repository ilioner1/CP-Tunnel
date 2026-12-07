# CP Psiphon Split

افزونهٔ مستقل Rust برای **آپلود جدا، دانلود جدا** در CP-Tunnel. این حالت از باینری رلهٔ MASQUE v5 و گیت‌وی فعلی استفاده می‌کند و سرویس‌های جداگانهٔ خود را دارد.

| بخش | مسیر |
| --- | --- |
| ورودی برنامه | SOCKS5 روی لوپ‌بک سرور ایران، یک پورت برای هر کشور |
| آپلود XHTTP | رلهٔ مستقل ایران ← Aether و حداکثر ۲۰ همتای یکتای IPv6 ← گیت‌وی خارج روی TCP/18444 ← Xray خارج |
| دانلود XHTTP | Xray خارج روی TCP/18881 ← اتصال مستقیم Xray ایران |
| IP عمومی مقصد | SOCKS5 محلی Aether/Psiphon در خارج، با `EgressRegion` کشور همان پروفایل |

## نیازمندی‌ها

- هر دو سرور لینوکس AMD64 با systemd و Xray دارای XHTTP در PATH. [Xray Linux AMD64](https://github.com/XTLS/Xray-core/releases/download/v25.12.8/Xray-linux-64.zip)
- نصب فعال CP-Tunnel MASQUE v5 و توکن جفت‌شدهٔ فعلی در `/etc/ily-masque-upload/token` روی هر دو سرور. ایران از باینری‌های موجود `/opt/ily-masque-upload/relay` و `aether` استفاده می‌کند. خارج از گیت‌وی و virtualenv موجود در همان مسیر استفاده می‌کند.
- روی خارج بستهٔ [Aether v2.3.0 Linux x86_64](https://github.com/CluvexStudio/Aether/releases/tag/v2.3.0) را کامل استخراج کن تا باینری و ابزار Psiphon در پوشهٔ `pt/` در کنار هم باشند. مسیر باینری را به نصاب بده.
- نام دامنهٔ خارج باید به سرور واقعی خارج برسد و گواهی در مسیر متعارف Let's Encrypt موجود باشد. TCP/18444 و TCP/18881 باید از مسیرهای لازم در فایروال و پنل دیتاسنتر به خارج برسند. دانلود مستقیم به 18881 به مسیر مستقیم ایران تا آن سرور نیاز دارد.

## نصب

بستهٔ CP Psiphon را روی هر دو سرور از ZIP استخراج کن. از پوشهٔ استخراج‌شده، روی **خارج** اجرا کن. مثال از دامنهٔ فعلی استفاده می‌کند.

```bash
sudo install -d -m 700 /etc/cp-psiphon
sudo ./cp-psiphon init l.carmrkt.ir
sudo bash install.sh outside /opt/aether-psiphon/aether
```

فایل محرمانهٔ `/etc/cp-psiphon/profiles.json` را با SSH به **ایران** منتقل کن و با مالکیت root و مجوز 600 در همان مسیر قرار بده. UUIDهای داخل فایل برای هر دو سمت باید یکسان باشند. فایل را عمومی نکن. سپس در پوشهٔ بسته روی ایران اجرا کن:

```bash
sudo bash install.sh iran /opt/ily-masque-upload/peers h3
sudo cp-psiphon menu
```

حالت `h3` از MASQUE روی QUIC/UDP استفاده می‌کند. حالت جداگانهٔ `wireguard` از WireGuard روی UDP استفاده می‌کند و فقط در صورتی کار می‌کند که نسخهٔ Aether نصب‌شده و همتاهای انتخابی از آن پشتیبانی کنند. برای مقایسه می‌شود هر حالت را با همان فایل همتاها، کشور و مقصد آپلود آزمود. ابزار انتخاب خودکار بر اساس سرعت انجام نمی‌دهد.

رله ۲۰ IPv6 یکتای اول فایل داده‌شده را برمی‌دارد و از keepalive و اتصال مجدد CP-Tunnel استفاده می‌کند. برای انتخاب همتاهای مناسب، IPv6های تأییدشدهٔ خودت را در فایل قرار بده. وضعیت:

```bash
sudo journalctl -u cp-psiphon-relay.service -n 30 --no-pager
```

## کشور و پورت

پروفایل‌های اولیه از 21001 تا 21024 هستند. برای هر outbound در Xray، پروتکل `socks`، آدرس `127.0.0.1` و پورت کشور را بگذار. این آدرس برای پردازشی است که روی همان سرور و در همان فضای شبکه اجرا می‌شود. اگر Xray داخل کانتینر با شبکهٔ جداست، باید از مسیر خصوصی قابل دسترسی به SOCKS استفاده کند. SOCKSهای این نسخه فقط روی لوپ‌بک گوش می‌دهند و TCP CONNECT را ارائه می‌دهند. H3/WireGuard مربوط به حامل ترافیک بین سرورهاست.

برای افزودن کشور و پورت، منو را روی یکی از سرورها باز کن، فایل پروفایل اصلاح‌شده را خصوصی به سرور دیگر منتقل کن و دستور نصب مربوط به هر سمت را دوباره اجرا کن. اعمال تنظیمات یک‌بار Xray افزونه را ری‌استارت می‌کند.

۲۴ پروفایل اولیه از کدهای گزارش‌شده برای کانال عمومی سایفون انتخاب شده‌اند. موجودی کشورها به کانال و زمان اتصال بستگی دارد. مشابه PattN، مبنای بررسی فهرست همان اعلام زندهٔ Aether/Psiphon است:

```bash
sudo journalctl -u 'cp-psiphon-exit@*.service' --no-pager -o cat |
  grep -F 'psiphon can leave from:' | tail
```

در منو می‌شود `BR` را هم اضافه کرد. برزیل وقتی قابل استفاده است که کانال سایفون همان منطقه را ارائه کند. Xray برای خروجی ناموفق به اتصال مستقیم برنمی‌گردد.

نمونهٔ بررسی IP نهایی، روی ایران و از SOCKS کشور:

```bash
curl --max-time 20 --noproxy '' --proxy socks5h://127.0.0.1:21001 https://ipinfo.io/json
```

منابع: [PattN](https://github.com/patterniha/PattN)، [Aether](https://github.com/CluvexStudio/Aether)، [Psiphon Tunnel Core](https://github.com/Psiphon-Labs/psiphon-tunnel-core).
