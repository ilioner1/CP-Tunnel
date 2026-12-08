# CP MASQUE

رابط Rust برای اجرای یک outbound از Xray روی موتور Aether MASQUE موجود. به‌طور پیش‌فرض تا سه IP از هر خانواده را هم‌زمان از فایل peers می‌آزماید. هر مسیر با یک درخواست HTTPS از داخل هر دو پراکسی سنجیده می‌شود. اتصال‌های تازه بین مسیرهای IPv6 سالم توزیع می‌شوند و وقتی هیچ IPv6 سالمی باقی نماند، از IPv4 سالم استفاده می‌شود. برای یک جریان TCP، یک مسیر انتخاب می‌شود. در نبود مسیر سالم، درخواست به‌صورت مستقیم ارسال نمی‌شود.

## پیش‌نیازها

- Ubuntu 22.04 یا جدیدتر روی x86-64 برای بستهٔ Linux amd64
- Aether موجود با پشتیبانی `--masque --h3` و فایل IPهای MASQUE مجاز برای همین سرویس
- Xray روی PATH یا مسیر باینری با گزینهٔ `--xray` و curl
- فایل `ss://` ساده یا یک outbound در JSON هستهٔ Xray. خروجی کامل Xray با `--tag` هم پذیرفته می‌شود.
- Shadowsocks، VLESS، VMess، Trojan، SOCKS و HTTP با حامل TCP. برای PattN خروجی Xray JSON را انتخاب کنید. بکاپ کامل کلاینت، زنجیره‌های از پیش ساخته‌شده، پلاگین‌های Shadowsocks در URI و پروفایل‌های دارای مسیر دانلود جدا پشتیبانی نمی‌شوند.

این برنامه TCP CONNECT روی SOCKS5 ارائه می‌کند. UDP/443 مربوط به مسیر Aether تا peer است. تنظیمات ورودی، توکن‌های موجود، فایل peers و باینری‌های Aether و Xray در انتشار قرار ندارند.

## نصب

روی سرور ایران:

```bash
base=https://github.com/ilioner1/CP-Tunnel/releases/download/cp-masque-v0.1.0
curl -fLO "$base/cp-masque-linux-amd64.tar.gz" &&
curl -fLO "$base/SHA256SUMS" &&
sha256sum -c SHA256SUMS &&
tar -xzf cp-masque-linux-amd64.tar.gz &&
sudo install -m 0755 cp-masque /usr/local/bin/cp-masque
```

فایل کانفیگ را با دسترسی ۶۰۰ روی سرور قرار دهید. این مثال فرض می‌کند باینری و لیست Aether در `/opt/ily-masque-upload` موجودند.

```bash
sudo cp-masque /root/outbound.json --validate
sudo cp-masque /root/outbound.json
```

در اولین اجرا، منتظر پیام `ready` بمانید. برای IPv6 اجباری `--family 6` را اضافه کنید. اگر مسیر باینری یا peers فرق دارد، `--aether` و `--peers` را تنظیم کنید. وضعیت و لاگ هر مسیر با مجوز خصوصی در `/var/lib/cp-masque` ذخیره می‌شود.

```bash
curl --noproxy '' --proxy socks5h://127.0.0.1:10990 --max-time 15 https://example.com/
```

## تنظیم outbound در پنل سنایی

وقتی Xray پنل روی همان میزبان و همان فضای شبکه اجرا می‌شود، پروتکل `socks`، آدرس `127.0.0.1`، پورت `10990` و احراز هویت خاموش است. JSON outbound:

```json
{
  "tag": "cp-masque",
  "protocol": "socks",
  "settings": {
    "servers": [{"address": "127.0.0.1", "port": 10990}]
  }
}
```

در Routing پنل، ترافیک اینباند موردنظر را به تگ `cp-masque` هدایت کنید.

اگر پنل روی میزبان دیگری است، از مسیر خصوصی استفاده کنید. نمونهٔ فوروارد SSH که روی میزبان پنل اجرا می‌شود:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:10990:127.0.0.1:10990 USER@IRAN_HOST
```

اگر Xray پنل در کانتینر است، آدرس و پورت را از داخل فضای شبکهٔ همان کانتینر قابل دسترس کنید. برای اتصال مستقیم روی یک شبکهٔ خصوصی، آدرس خصوصی را با `--listen PRIVATE_IP:10990` و نام کاربری و فایل رمز را با `--username` و `--password-file` تنظیم کنید. همان اطلاعات را در outbound پنل بگذارید. SOCKS5 به خودی خود اتصال بین پنل و سرور ایران را رمز نمی‌کند.

## ساخت از سورس

```bash
cargo test --locked
cargo build --release --locked
```
