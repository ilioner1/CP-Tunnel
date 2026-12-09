# CP Bond pilot

پایلوت دوطرفه برای VLESS فعلی. برنامهٔ Rust روی سرور ایران دادهٔ یک جریان TCP را بین چند اتصال مجاز Aether MASQUE پخش می‌کند. رلهٔ خارج تکه‌ها را مرتب می‌کند و فقط به اینباند TCP محلی VLESS می‌فرستد. دانلود هم از مجموعهٔ مسیرهای همان رله عبور می‌کند. تکهٔ بعدی به‌محض آماده‌شدن تحویل می‌شود و بافر فقط تکه‌های زودرس را تا پر شدن جای خالی نگه می‌دارد.

آزمون مسیر فقط روی IPهای صریح در فایل `peers` انجام می‌شود. معیار انتخاب RTT واقعی رفت‌وبرگشت WebSocket تا رلهٔ خارج است. پس از پر شدن ظرفیت، نامزدهای بعدی به‌آرامی بررسی می‌شوند و جایگزینی فقط وقتی انجام می‌شود که نامزد دست‌کم ۵ میلی‌ثانیه و بیش از ۱۵٪ سریع‌تر باشد. اگر یک مسیر قطع شود، تکه‌های تأییدنشده می‌توانند روی مسیرهای باقی‌مانده دوباره ارسال شوند.

## آماده‌سازی روی هر دو سرور

```bash
base=https://github.com/ilioner1/CP-Tunnel/releases/download/cp-bond-pilot-v0.1.0
work=$(mktemp -d) &&
cd "$work" &&
curl -fLO "$base/cp-bond-pilot-linux-amd64.tar.gz" &&
curl -fLO "$base/SHA256SUMS" &&
sha256sum -c SHA256SUMS &&
tar -xzf cp-bond-pilot-linux-amd64.tar.gz
```

## خارج

این مثال فرض می‌کند VLESS خام روی `127.0.0.1:443` پذیرفته می‌شود و گواهی Let’s Encrypt دامنهٔ `l.carmrkt.ir` روی همین سرور موجود است. دامنه باید از مسیر Aether به همین سرور و پورت `18445/TCP` برسد. اگر رکورد پشت پراکسی HTTP است، از نامی استفاده کنید که اتصال مستقیم به این پورت را ارائه کند. فایروال ارائه‌دهنده و میزبان باید اتصال مجاز به این پورت را بپذیرند. رله به Python 3.11 یا جدیدتر با websockets نیاز دارد و نصاب، در صورت نبود محیط موجود، محیط جدا می‌سازد.

```bash
sudo bash pilot.sh outside l.carmrkt.ir 443
sudo cat /etc/cp-bond-pilot/token
```

توکن برای جفت کردن دو طرف است و باید خصوصی بماند.

## ایران

نصاب از باینری‌های Aether و Xray نسخهٔ نصب‌شدهٔ CP MASQUE Standalone و UUID پروفایل VLESS ذخیره‌شده استفاده می‌کند. برای حالت پایلوت دو مسیر:

```bash
sudo bash pilot.sh iran l.carmrkt.ir 2
```

در اولین نصب، توکن خارج را در ترمینال ایران وارد کنید. نسخهٔ پایه روی پورت `10990` و پایلوت روی پورت `10991` می‌مانند. اگر پورت درگاه‌های WARP موجود متفاوت است، قبل از اجرا `CP_BOND_AETHER_PORT` را تنظیم کنید. پایلوت اولیه با H3 اجرا می‌شود.

```bash
sudo journalctl -u cp-bond-pilot-iran.service -f
curl -fsS --noproxy '' --proxy socks5h://127.0.0.1:10991 --max-time 20 https://example.com/
```

برای مقایسهٔ سرعت، یک URL ثابت برای فایل آزمایشی خود وارد کنید. خروجی `curl` بایت بر ثانیه است.

```bash
read -r -p 'Test file URL: ' test_url
for port in 10990 10991; do
  curl -fSs --noproxy '' --proxy "socks5h://127.0.0.1:$port" --max-time 120 \
    -o /dev/null -w "port=$port bytes=%{size_download} bytes_per_sec=%{speed_download}\n" "$test_url"
done
```

اگر لاگ دو مسیر سالم نشان داد، همین دستور را با فایل شامل IPهای مجاز و تعداد بیشتر اجرا کنید. ظرفیت ۳۰ به معنای تضمین پیدا شدن ۳۰ مسیر کاری نیست. هر مسیر باید یک IP متمایز در فایل داشته باشد و اتصال واقعی به رله برقرار کند.

```bash
sudo bash pilot.sh iran l.carmrkt.ir 30 /root/approved-warp-peers.txt
```

در پنل سنایی روی همان سرور و فضای شبکه، اوتباند آزمایشی از نوع `socks` روی `127.0.0.1:10991` بدون نام کاربری و رمز است.

## توقف پایلوت

روی ایران:

```bash
sudo systemctl disable --now cp-bond-pilot-socks.service cp-bond-pilot-iran.service
```

روی خارج:

```bash
sudo systemctl disable --now cp-bond-pilot-gateway.service
```
