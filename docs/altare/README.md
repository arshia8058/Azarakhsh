# راه‌اندازی AZARAKHSH روی Altare — آموزش کامل قدم‌به‌قدم

این پوشه آموزش کامل اجرای AZARAKHSH روی **Altare** است: ساخت Sandbox،
پورت‌ها (Allocation)، دامنه HTTPS رایگان، دستور شروع (Startup)،
چیدمان پروتکل‌ها روی پورت‌های محدود، و رفع اشکال. برای نصب روی
سرور واقعی Ubuntu به [README اصلی](../../README.md) و
[docs/INSTALL.md](../INSTALL.md) نگاه کنید؛ اینجا فقط مسیر Altare است.

> ⚠️ **قبل از شروع بخوانید — محدودیت‌های واقعی Altare:**
> - Sandbox یک محیط **proot** است: روت داخل سندباکس هستید، ولی کرنل و
>   systemd هاست دست شما نیست و **`/dev/net/tun` وجود ندارد**.
> - فقط پورت‌های **Allocation** از اینترنت قابل‌دسترس‌اند. هر
>   Allocation یک پورت تصادفی در بازه 25xxx است؛ **نمی‌شود پورت دلخواه
>   مثل 443، 8443، 8080 یا 51820 انتخاب کرد.** پورت 443 فقط از راه
>   دامنه HTTPS رایگان (TCP) در دسترس است و UDP ندارد.
> - فایل‌ها و نصب‌ها بعد از ری‌استارت می‌مانند، ولی **پروسه‌ها نه**؛
>   همه‌چیز باید از Startup Command بالا بیاید.
> - قوانین Altare را رعایت کنید: یک اکانت برای هر نفر. اکانت اضافه
>   نسازید و یک شماره تلفن را به چند اکانت وصل نکنید.

## فهرست

- [قدم ۱ — ساخت Sandbox اوبونتو](#قدم-۱--ساخت-sandbox-اوبونتو)
- [قدم ۲ — پورت‌ها (Allocation)](#قدم-۲--پورتها-allocation)
- [قدم ۳ — دامنه HTTPS رایگان](#قدم-۳--دامنه-https-رایگان)
- [قدم ۴ — نصب AZARAKHSH و هسته‌ها](#قدم-۴--نصب-vireon-و-هستهها)
- [قدم ۵ — چیدمان پروتکل‌ها روی پورت‌های محدود](#قدم-۵--چیدمان-پروتکلها-روی-پورتهای-محدود)
- [قدم ۶ — دستور شروع (Startup) و ماندگاری](#قدم-۶--دستور-شروع-startup-و-ماندگاری)
- [قدم ۷ — تنظیم پنل و اولین کاربر](#قدم-۷--تنظیم-پنل-و-اولین-کاربر)
- [رفع اشکال Altare](#رفع-اشکال-altare)
- [English summary](#english-summary)

## قدم ۱ — ساخت Sandbox اوبونتو

1. وارد [console.altare.gg](https://console.altare.gg) شوید.
2. یک اپ جدید از نوع **Ubuntu 24.04 Sandbox** بسازید (نه Node/Python؛
   AZARAKHSH باینری مستقل است و به nginx و sing-box و ابزار سیستمی نیاز
   دارد).
3. منابع رایگان معمول: ۱٫۲۵ هسته CPU، ‏۴ گیگابایت RAM، ‏۱۵ گیگابایت
   دیسک — برای پنل و چند کاربر کافی است.
4. کشور/نود را انتخاب کنید. اگر نودی پیام «No available node … fits
   this app» داد، نود دیگری (مثلاً پراگ به‌جای آمستردام) را امتحان
   کنید؛ کشور سرور بعداً در نام کانفیگ‌ها با پرچم همان کشور می‌آید.
5. کلید SSH خودتان را اضافه کنید (اختیاری)؛ کار اصلی از کنسول وب
   Altare انجام می‌شود.
6. بعد از ساخت، این‌ها را یادداشت کنید: آدرس مستقیم
   `<node>.altare.global:<port>`، پورت Allocation اصلی و IP عمومی
   سرور (از متغیر محیطی `SERVER_IP` داخل سندباکس).

داخل سندباکس کاربر `root` هستید، ولی این روتِ proot است: systemd،
کرنل و TUN دست شما نیست و بعضی فرمان‌ها (مثل `systemctl`) وجود
ندارند. ابزارهای پایه را با apt نصب کنید:

```bash
apt-get update
apt-get install -y curl ca-certificates nginx jq openssl \
  iproute2 procps libarchive-tools libnginx-mod-stream
```

> نکته proot: ‏GNU tar نمی‌تواند آرشیوهای دارای زیرپوشه را داخل
> سندباکس باز کند؛ برای استخراج از `bsdtar` (بسته libarchive-tools)
> استفاده کنید.

## قدم ۲ — پورت‌ها (Allocation)

در صفحه اپ ← **Network** فهرست Allocationها را می‌بینید. هر Allocation
یک پورت است که هم TCP و هم UDP آن از اینترنت فوروارد می‌شود (UDP روی
پورت تخصیصی تست و تأیید شده است). پورت‌های دیگر (51820، ‏443 مستقیم،
پورت پنل و…) از اینترنت بسته‌اند.

- پلن رایگان **یک** Allocation دارد. پورت اضافه با «Extra allocation
  slot» خریده می‌شود (در زمان نوشتن: 11.25 Bolts یک‌باره، بدون پول
  واقعی؛ اسلات با حذف اپ به تیم برمی‌گردد). خرید فقط با تصمیم صاحب
  اکانت.
- شماره پورت **تصادفی و غیرقابل‌انتخاب** است (بازه 25xxx). حذف و
  دوباره اضافه‌کردن هم فقط یک شماره تصادفی دیگر می‌دهد و به
  443/8443/8080/51820 نمی‌رسد.
- Allocation اصلی (Primary) را دست نزنید: دامنه‌های HTTPS به همان
  وصل‌اند.

چیدمان پیشنهادی:

| حالت | چیدمان |
|---|---|
| یک پورت | VLESS/VMess/Trojan روی دامنه HTTPS (443) با WebSocket؛ MTProto با مسیریابی SNI روی همان پورت TCP؛ WireGuard روی UDP همان پورت |
| دو پورت (پیشنهادی) | پورت اصلی: دامنه HTTPS + MTProto + Shadowsocks؛ پورت دوم: WireGuard مستقیم روی UDP (بدون دمux) |

## قدم ۳ — دامنه HTTPS رایگان

1. در صفحه اپ ← **Domains** یک زیردامنه رایگان زیر `go.altare.global`
   بسازید (مثلاً `panel.example.com`) از نوع
   **HTTPS reverse proxy** به پورت Allocation اصلی.
2. این دامنه روی اینترنت با HTTPS (443) جواب می‌دهد و به پورت اصلی
   شما می‌رسد؛ پنل، ساب‌لینک و کانفیگ‌های WebSocket از همین مسیر
   می‌آیند.
3. نکته فنی مهم: پروکسی HTTPS آلتار هدر `Host` را حفظ نمی‌کند و نام
   دامنه را در `X-Forwarded-Host` می‌فرستد. پس در nginx مسیریابی
   دامنه را با `$http_x_forwarded_host` انجام دهید، نه `server_name`
   تنها؛ وگرنه درخواست به سرور پیش‌فرض اشتباه می‌رود.

## قدم ۴ — نصب AZARAKHSH و هسته‌ها

نصب‌کننده Ubuntu ‏(`installer/install.sh`) برای سرور واقعی با systemd
است؛ روی Altare دستی نصب کنید:

1. باینری AZARAKHSH و فرانت‌اند بیلدشده را روی سندباکس بیاورید (دانلود از
   لینک موقت + بررسی SHA-256 قبل از استخراج؛ با `bsdtar` باز کنید).
   مسیر پیشنهادی: `/opt/vireon-test/` با `app/vireon` و
   `app/frontend/`.
2. کانفیگ بسازید: پنل فقط روی `127.0.0.1:18080` گوش بدهد
   (`panel bind/port` در config.toml)؛ nginx آن را به بیرون می‌رساند.
3. مهاجرت و مدیر اولیه:

```bash
cd /opt/vireon-test
./app/vireon migrate --config config.toml
VIREON_ADMIN_PASSWORD='رمز-قوی' ./app/vireon create-admin \
  --config config.toml --username arshia
nohup ./app/vireon serve --config config.toml >> logs/vireon.log 2>&1 &
curl http://127.0.0.1:18080/healthz   # باید ok برگردد
```

رمز مدیر را در فایل با دسترسی 600 نگه دارید و در چت/لاگ چاپ نکنید.

4. هسته‌ها را جدا نصب کنید (پنل هسته نصب نمی‌کند): **sing-box** برای
   VLESS/VMess/Trojan/Shadowsocks/WireGuard/Hysteria2 و **telemt** برای
   پروکسی تلگرام (هسته MTProto همین telemt است). کانفیگ sing-box را از پنل (بخش اینباندها/پروتکل‌ها) بگیرید
   و با `sing-box check` اعتبارسنجی کنید.
5. nginx: یک لایه stream روی پورت اصلی TCP (مسیریابی SNI: دامنه
   FakeTLS پروکسی تلگرام به telemt، بقیه به HTTP داخلی) و یک لایه HTTP
   داخلی که مسیرهای WebSocket هر پروتکل (`/vireon-vless` و…) را به
   اینباند محلی sing-box و بقیه را به پنل (18080) می‌رساند. مسیر
   `/sub/` حتماً باید به خود AZARAKHSH برسد، نه فایل استاتیک.

## قدم ۵ — چیدمان پروتکل‌ها روی پورت‌های محدود

وضعیت صادقانه روی Altare (تست‌شده با کلاینت واقعی):

| پروتکل | مسیر | وضعیت |
|---|---|---|
| VLESS / VMess / Trojan | دامنه HTTPS ‏443 + WebSocket + TLS | ✅ کار می‌کند (پینگ حدود ۱۲۵–۱۶۷ms از ایران) |
| MTProto (پروکسی تلگرام) | پورت اصلی TCP + مسیریابی SNI | ✅ کار می‌کند |
| Shadowsocks | UDP پورت اصلی + TCP از راه WebSocket bridge | ✅ روی سرور تست شده |
| WireGuard | UDP پورت دوم (مستقیم، بدون دمux) | ⚠️ سرور سالم است؛ بعضی اینترنت‌های ایران UDP پورت‌های بالا را می‌بندند و فقط با VPN دیگر پینگ می‌دهد |
| Hysteria2 | UDP پورت 25167 (همان شماره MTProto روی TCP اشکالی ندارد) | ⚠️ برگشته ولی **قفل‌دار (gated)**: پیش‌فرض خاموش و تأییدنشده؛ تا تست واقعی روی گوشی و تیک «تأیید شده» هیچ لینکی در اشتراک نمی‌آید — هنوز کارکردش روی گوشی ثابت نشده |

نکته‌های مهم:

- **اینباندها:** از صفحه «اینباندها» برای هر پروتکل اینباند بسازید
  (ترنسپورت tcp/ws/grpc/httpupgrade/xhttp و امنیت none/tls/reality).
  روی Altare برای VLESS/VMess/Trojan حالت **ws + tls روی دامنه** را
  بگذارید. SNI و Host روی همان پیش‌فرض بمانند تا کاربر گیج نشود؛
  هرکس خواست از همان‌جا عوض می‌کند. کانفیگ هسته را از
  `GET /api/inbounds/config?engine=singbox` (یا `engine=xray` برای
  xhttp) بگیرید.
- **WireGuard/AmneziaWG:** شبکه داخلی `10.66.0.0/16` و آدرس سرور
  `10.66.0.1` است؛ زیرشبکه endpoint هسته باید دقیقاً همین باشد.
  endpoint لینک‌ها از هاست اختصاصی پروتکل، وگرنه دامنه front، وگرنه
  هاست عمومی می‌آید (دامنه HTTPS پنل UDP رد نمی‌کند؛ بخش تشخیص پنل
  اگر endpoint اشتباه باشد هشدار می‌دهد). فایل `.conf` آماده
  (WireGuard و AmneziaWG) از صفحه اشتراک کاربر و جزئیات کاربر در پنل
  دانلود می‌شود. پروکسی AmneziaWG حالا لاگ جلسه/آمار دوره‌ای دارد
  (فقط اندازه/جهت/شمارش، بدون کلید و IP کاربر) و لیست peer را با
  تغییر فایل conf دوباره می‌خواند. اگر روی اینترنت مستقیم پینگ نداد
  ولی با VPN دیگر داد، مشکل فیلتر UDP همان اینترنت است، نه سرور.
  مصرف و آنلاین‌بودن WG/AWG در حجم کاربر حساب نمی‌شود؛ سقف حجم از
  این مسیر قابل دورزدن است.
- **MTProto (telemt، دو نمونه جدا):** وقتی کانال اسپانسری فعال است،
  دو نمونه telemt پشت همان پورت اصلی کار می‌کنند و nginx stream با
  SNI آن‌ها را جدا می‌کند: نمونه اسپانسر (مسیر سرورهای میانی تلگرام،
  کانال نمایش داده می‌شود، کندتر) و نمونه مستقیم `telemt-direct.toml`
  (اتصال مستقیم، سریع، بدون کانال) برای کاربرانی که تیک اسپانسرشان
  خاموش است. کاربر بدون اسپانسر بعد از دیپلوی باید اشتراکش را تازه
  کند تا لینک مستقیم را بگیرد؛ لینک قبلی تا آن موقع از مسیر اسپانسر
  کار می‌کند. سکرت FakeTLS و SNI هر نمونه در telemt و پنل باید دقیقاً
  یکی باشند. آمار پروکسی فقط گروهی است؛ مصرف MTProto در حجم کاربر
  حساب نمی‌شود و غیرفعال/منقضی‌کردن کاربر دسترسی پروکسی تلگرامش را
  قطع نمی‌کند (سکرت بین گروه مشترک است). این چیدمان هنوز روی هاست
  زنده و گوشی واقعی ثابت نشده — چک‌لیست دیپلوی پایین را اجرا کنید.
- کانفیگی که روی این هاست کار نمی‌کند را در ساب‌لینک نگذارید؛ کاربر
  کانفیگ خراب می‌بیند و گیج می‌شود.
- **Hysteria2 (قفل‌دار، هنوز تأیید نشده):** روی Altare پورتش را
  **25167** بگذارید (UDP آن آزاد است؛ MTProto روی TCP همان شماره
  مشکلی ندارد، ولی با پورت UDP وایرگارد/AmneziaWG نباید یکی شود —
  پنل خودش جلویش را می‌گیرد). گواهی خودامضا را یک‌بار با
  `scripts/hysteria2_cert.py --sni <دامنه> --cert /opt/vireon-test/tls/cert.pem --key /opt/vireon-test/tls/key.pem`
  بسازید (دوباره اجرا کردنش گواهی را عوض نمی‌کند) و خروجی
  `pinnedCA256=...` را در کارت Hysteria2 پنل بگذارید؛ مسیر گواهی/کلید
  را هم همان `/opt/vireon-test/tls/...` ست کنید، SNI همان دامنه،
  رمز obfs (salamander) بگذارید و سرعت بالا/پایین را ۰ نگه دارید
  (پیش‌فرض BBR). بعد پروتکل را روشن و برای کاربر تست تیکش را بزنید؛
  لینک هنوز در اشتراک نمی‌آید. اول روی گوشی واقعی تست کنید؛ فقط
  اگر واقعاً وصل شد و سرعت داشت، تیک «تأیید شده» را بزنید تا لینک
  برای همه بیاید. قبل از آن هیچ ادعای «کار می‌کند» نکنید. توجه:
  اگر در دیتابیس قدیمی ردیف `proto_hysteria2_enabled=1` از قبل از
  حذف ۲۰۲۶-۱۲-۲۰ مانده باشد، موقع دیپلوی چک و خاموشش کنید تا
  ناخواسته روشن بالا نیاید (تأییدشده پیش‌فرض خاموش می‌ماند).

## قدم ۶ — دستور شروع (Startup) و ماندگاری

بعد از هر ری‌استارت سندباکس، پروسه‌ها می‌میرند و SSH روی پورت اصلی
برمی‌گردد. دستور شروع (Startup Command) در تنظیمات اپ باید همه‌چیز را
خودکار بالا بیاورد:

1. پروسه SSH آلتار (`altare-sshd`) را بکشد تا پورت اصلی آزاد شود.
2. وارد محیط proot شود و به‌ترتیب nginx، ‏sing-box، ‏telemt (هر دو نمونه اسپانسر و مستقیم)، پل
   Shadowsocks و خود AZARAKHSH را با `nohup` بالا بیاورد.
3. **عامل گزارش‌دهی (telemetry agent) را هم بالا بیاورد** — بدون آن
   آنلاین‌بودن کاربرها، شمارش مصرف و سقف دستگاه/سرعت کار نمی‌کند و
   داشبورد هشدار «عامل راه‌اندازی نشده/گزارش نفرستاده» می‌دهد (این
   یعنی عامل اجرا نمی‌شود، نه اینکه هسته‌ها قدیمی‌اند). روی Altare
   systemd نیست و هیچ‌چیز عامل را خودکار اجرا نمی‌کند؛ Startup باید
   خودش اجراش کند:
   - یک‌بار در پنل توکن بسازید (تنظیمات/اتصال‌ها ← توکن گزارش هسته) و
     در فایل با دسترسی 600 روی سندباکس بگذارید (مثلاً
     `/opt/vireon-test/agent.token`)؛ توکن در چت/لاگ چاپ نشود. چرخش
     توکن در پنل، توکن قبلی عامل را باطل می‌کند.
   - env عامل: `VIREON_PANEL_URL=http://127.0.0.1:18080`،
     `VIREON_INGEST_TOKEN_FILE=/opt/vireon-test/agent.token`،
     `VIREON_CLASH_URL=http://127.0.0.1:9090` (همان clash_api داخل
     کانفیگ sing-box؛ سکرتش اگر ست شده با
     `VIREON_CLASH_SECRET_FILE`)، `VIREON_POLL_SECONDS=20` و
     `VIREON_STATE_FILE=/opt/vireon-test/agent-state.json` (مسیر
     ماندگار، نه /tmp).
   - اجرا در Startup بعد از sing-box و پنل:
     `nohup python3 /opt/vireon-test/agent/vireon_agent.py >> logs/agent.log 2>&1 &`
     (فایل عامل از `agent/vireon_agent.py` ریپو روی سندباکس کپی شود).
   - تأیید: ظرف ~۲۰ ثانیه هشدار داشبورد باید برود و «آخرین گزارش
     عامل» تازه شود؛ اگر ماند، `logs/agent.log` را ببینید (401 یعنی
     توکن اشتباه/چرخیده، connection refused یعنی پنل/Clash API بالا
     نیست یا آدرس اشتباه است).
4. سلامت را چک کند (`curl 127.0.0.1:18080/healthz`).

قانون‌های طلایی ماندگاری:

- **هرگز باینری زنده را قبل از آماده و تأییدشدن جایگزین پاک نکنید.**
  اول دانلود و SHA-256، استخراج در پوشه جدا، بکاپ از نسخه فعلی، بعد
  جایگزینی و ری‌استارت.
- Startup فقط به فایل محلی روی سندباکس (`/opt/vireon-test/app/vireon`)
  اشاره کند، **نه لینک دانلود موقت**؛ لینک منقضی یعنی پنل بعد از
  ری‌استارت بالا نمی‌آید.
- اسکریپت‌های تست و کانفیگ کلاینت را زیر `/opt` نگه دارید، نه `/tmp`
  (با ری‌استارت پاک می‌شود).
- کنسول وب Altare خروجی و heredoc را گاهی می‌خورد؛ برای کارهای حساس
  از فایل اسکریپت آماده (آپلود + اجرا) یا Startup Command استفاده
  کنید و نتیجه را در فایل لاگ بنویسید.

## قدم ۷ — تنظیم پنل و اولین کاربر

1. پنل را روی دامنه HTTPS باز کنید و با مدیر اولیه وارد شوید.
2. در تنظیمات، هاست عمومی را دامنه پنل و IP سرور را درست بگذارید؛
   تشخیص کشور (GeoIP) را اجرا کنید تا پرچم کشور در نام کانفیگ‌ها
   بیاید.
3. پورت WireGuard را در تنظیمات پروتکل برابر پورت دوم Allocation و
   پورت Shadowsocks را برابر پورت اصلی بگذارید؛ بعد از هر تغییر
   تنظیمات، ساب‌لینک کاربر را rotate کنید تا کانفیگ تازه بگیرد.
4. کاربر بسازید، لینک اشتراک را از صفحه جزئیات کاربر کپی کنید و در
   کلاینت (v2rayNG/NekoBox/Hiddify) وارد کنید. صفحه اشتراک در مرورگر
   کپی دانه‌دانه هر کانفیگ و QR هم دارد.
5. قبل از اعلام «درست شد»، با کلاینت واقعی و اینترنت مستقیم تست
   کنید؛ پینگ TCP کلاینت سلامت پروتکل UDP را ثابت نمی‌کند.

## چک‌لیست دیپلوی تغییرات اخیر (قبل از ادعای «کار می‌کند»)

این موارد در کد آماده و تست شده‌اند ولی روی هاست زنده/گوشی واقعی
ثابت نشده‌اند؛ نسخه پنل هم بدون تأیید صاحب اکانت بالا نمی‌رود.
ترتیب اجرا روی سندباکس (اول بکاپ، بعد هر قدم با بررسی):

1. **Hysteria2 (قفل‌دار):** در دیتابیس ردیف قدیمی
   `proto_hysteria2_enabled` را چک کنید؛ اگر از قبل از حذف
   ۲۰۲۶-۱۲-۲۰ مقدار ۱ مانده، خاموشش کنید تا ناخواسته روشن بالا
   نیاید (`proto_hysteria2_verified` پیش‌فرض خاموش می‌ماند).
   پورت UDP را **25167** بگذارید (با UDP وایرگارد/AmneziaWG یکی
   نشود؛ MTProto روی TCP همان شماره اشکالی ندارد). گواهی ماندگار
   را یک‌بار با `scripts/hysteria2_cert.py` در
   `/opt/vireon-test/tls/cert.pem` و `key.pem` بسازید، مسیرها و
   `pinnedCA256` خروجی را در کارت Hysteria2 پنل بگذارید، obfs
   بگذارید، سرعت‌ها ۰. فقط بعد از تست واقعی روی گوشی تیک
   «تأیید شده» را بزنید؛ قبل از آن لینکی در اشتراک نمی‌آید.
2. **MTProto مستقیم/اسپانسر:** نمونه دوم telemt را برای
   `telemt-direct.toml` در Startup بالا بیاورید (پوشه state/cache
   جدا، فقط loopback روی پورت مستقیم پنل، پیش‌فرض 10005). در
   nginx stream هر دو SNI را map کنید (اسپانسر به هسته اسپانسر،
   مستقیم به 10005، بقیه به front HTTPS داخلی؛ قالب
   `installer/nginx-front-stream.conf.example`). در env سینک:
   `VIREON_MTPROTO_CONFIG`، `VIREON_MTPROTO_DIRECT_CONFIG` و
   دستورهای ری‌استارت/توقف هر دو نمونه
   (`VIREON_MTPROTO_RESTART_CMD`/`STOP_CMD` و
   `VIREON_MTPROTO_DIRECT_RESTART_CMD`/`STOP_CMD`) را ست کنید؛
   بازنویسی پورت front به loopback فقط روی کانفیگ اسپانسر اعمال
   شود، کانفیگ مستقیم دست نخورد. بعد از سینک، کاربران بدون
   اسپانسر اشتراک را تازه کنند و سرعت واقعی دانلود تلگرام (نه
   پینگ نمایشی) روی گوشی سنجیده شود.
3. **پورت‌های تخصیصی:** `25599` (Sudoku) را به
   `VIREON_ALLOCATED_PORTS` / تنظیم `allocated_ports` اضافه کنید
   تا تشخیص پنل درباره پورت‌های باز صادقانه باشد؛ بقیه پورت‌های
   تخصیصی فعلی هم همان‌جا کامل باشند.
4. **نگهداری ساعتی و لاگ:** اولین پاس حدود ۶۰ ثانیه بعد از بالا
   آمدن پنل اجرا می‌شود و بعد ساعتی؛ در لاگ خط
   `maintenance pass ran_at=... users_disabled=... backup_ran=...
   backup_reason=...` را ببینید و `maintenance_last_run_at` را در
   تنظیمات چک کنید. `backup_ran=false backup_reason=disabled`
   یعنی فقط بکاپ خودکار خاموش است (پیش‌فرض)، نه اینکه نگهداری
   اجرا نشده. سطح لاگ را روی info نگه دارید (debug فقط موقت برای
   عیب‌یابی) و برای `vireon.log` چرخش/سقف اندازه بگذارید تا دیسک
   سندباکس پر نشود.
5. **هشدارهای سینک و بکاپ:** اگر اسکریپت سینکی WARNING بلند داد
   ولی exit=0 برگشت، یعنی کانفیگ روی دیسک عوض شده ولی دستور
   ری‌استارت/توقفش خالی است و هسته قدیمی هنوز با کانفیگ قبلی
   کار می‌کند؛ env را درست کنید، هشدار را نادیده نگیرید (exit 0
   عمدی است تا watcher سینک نمیرد). بکاپ‌های `singbox.json`
   کنار کانفیگ خودکار تا ۱۰ تای آخر نگه داشته می‌شوند.
6. **پوشه قدیمی OpenVPN:** اگر روی سندباکس پوشه/فایل باقی‌مانده
   OpenVPN هست، پاک‌کردنش فقط با تأیید صاحب اکانت و بعد از بکاپ
   انجام شود؛ در کد و کانفیگ فعلی هیچ اثری از OpenVPN نیست و
   نباید برگردد.
7. **حدهای صادقانه باقی‌مانده:** مصرف WG/AWG و MTProto در حجم
   کاربر حساب نمی‌شود (سقف حجم از این مسیرها قابل دورزدن است)،
   غیرفعال/منقضی‌کردن کاربر دسترسی MTProto او را قطع نمی‌کند،
   محدودیت سرعت هر کاربر تا وقتی عامل اجرای واقعی‌اش را گزارش
   ندهد فعال حساب نمی‌شود، و Hysteria2/مسیر مستقیم MTProto تا
   تست گوشی صاحب اکانت «کار می‌کند» حساب نمی‌شوند.

## رفع اشکال Altare

- **پنل روی دامنه باز نمی‌شود ولی healthz محلی ok است:** مسیریابی
  nginx با `X-Forwarded-Host` را چک کنید (قدم ۳) و اینکه دامنه به
  پورت اصلی وصل است.
- **همه کانفیگ‌ها ‎-1:** پورت کانفیگ Allocation نیست، یا هسته بالا
  نیست. روی Altare فقط پورت‌های Allocation و دامنه 443 کار می‌کنند.
- **فقط UDPها خراب‌اند (WireGuard):** فیلتر UDP اینترنت کاربر است؛
  با یک VPN دیگر تست کنید — اگر آن‌جا پینگ داد، سرور سالم است.
  راه‌حل روی این هاست: کانفیگ‌های WS/TLS روی 443.
- **بعد از ری‌استارت همه‌چیز خوابیده:** Startup Command را چک کنید؛
  احتمالاً به لینک منقضی یا فایل پاک‌شده اشاره می‌کند.
- **استخراج tar خطا می‌دهد:** از `bsdtar` استفاده کنید (محدودیت
  proot).
- **ساب‌لینک `subscription not found`:** توکن rotate/revoke شده؛
  لینک جدید از پنل بگیرید.

## English summary

Run AZARAKHSH on an **Ubuntu 24.04 Sandbox** (proot: no systemd, no
`/dev/net/tun`). Only
**Allocation ports** (random 25xxx, TCP+UDP; extra slot = 11.25 Bolts
once) are reachable from the internet; 443/8443/8080/51820 cannot be
chosen — 443 exists only via the free `go.altare.global` HTTPS domain
(TCP only, Host arrives as `X-Forwarded-Host`, so route nginx on that
header). Proven layout: VLESS/VMess/Trojan over WS/TLS on the domain,
MTProto via SNI routing on the primary TCP port, Shadowsocks on the
primary port, WireGuard direct on a second allocation's UDP (some
Iranian ISPs block high-port UDP — server-healthy but no direct ping).
Hysteria2 is back but gated (default off + unverified; no
subscription link until an admin confirms a real phone test —
not yet proven working). On Altare set its port to 25167/UDP
(MTProto TCP on the same number is fine), generate the persistent
self-signed cert with `scripts/hysteria2_cert.py` under
`/opt/vireon-test/tls/`, and set cert/key paths + pinnedCA256 in
the panel. Files persist
across restarts, processes do not: the Startup Command must kill
`altare-sshd` and relaunch nginx/sing-box/telemt (sponsor + direct instances)/AZARAKHSH from local files
only (never an expiring download link), and never delete the live
binary before a verified replacement exists. Use `bsdtar` for
extraction inside proot. MTProto runs as two telemt instances
(sponsor middle-proxy + direct) split by FakeTLS SNI in nginx
stream once a sponsor is active; non-sponsor users refresh their
subscription for the direct link. WG/AWG and MTProto traffic is
not counted toward per-user volume, and disabling a user does not
revoke MTProto access. Hourly maintenance runs ~60s after start,
then hourly (`maintenance_last_run_at` in settings proves it;
`backup_ran=false backup_reason=disabled` only means the
scheduled backup is off). Before claiming any of this works live,
run the deploy checklist above (legacy Hysteria2 enabled-row
check, UDP 25167, cert under `/opt/vireon-test/tls`, direct telemt
startup + nginx SNI map + sync env, `25599` in allocated ports,
log rotation/info level; old OpenVPN folder cleanup only with
owner approval). Full protocol status:
[docs/PROTOCOLS.md](../PROTOCOLS.md).


## اینباند دامنه‌ای خودکار (بدون پورت جدا)

در فرم اینباند حالت پیش‌فرض «روی دامنه (۴۴۳)» است: پنل خودش پورت
داخلی آزاد و مسیر یکتا می‌سازد و کانفیگ روی دامنه:۴۴۳ کار می‌کند؛
چند اینباند روی همین ۴۴۳ جا می‌شوند و برای هرکدام پورت تخصیصی لازم
نیست. فقط اینباند «مستقیم روی آی‌پی» پورت Allocation می‌خواهد.
راه‌اندازی یک‌باره روی سندباکس: داخل بلوک HTTP دامنه پنل در nginx
خط `include /opt/vireon-test/nginx/vireon-routes.conf;` را اضافه
کنید (فایل را اول خالی بسازید)، بعد در Startup یا پنل این‌ها را ست
کنید: `VIREON_NGINX_ROUTES_FILE=/opt/vireon-test/nginx/vireon-routes.conf`
و دستورهای تست/ری‌لود nginx سندباکس در `VIREON_NGINX_TEST_CMD` و
`VIREON_NGINX_RELOAD_CMD`؛ یا در sync watcher کنار `sync_inbounds.py`
اسکریپت `scripts/sync_nginx_routes.py` را با همان env اجرا کنید.
اگر تست/ری‌لود nginx خطا بدهد، فایل مسیرها به حالت قبلی برمی‌گردد
(rollback) و خطا صادقانه در پاسخ پنل دیده می‌شود.
