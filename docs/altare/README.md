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
   VLESS/VMess/Trojan/Shadowsocks/WireGuard و **mtg** برای پروکسی
   تلگرام. کانفیگ sing-box را از پنل (بخش اینباندها/پروتکل‌ها) بگیرید
   و با `sing-box check` اعتبارسنجی کنید.
5. nginx: یک لایه stream روی پورت اصلی TCP (مسیریابی SNI: دامنه
   FakeTLS پروکسی تلگرام به mtg، بقیه به HTTP داخلی) و یک لایه HTTP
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
| Hysteria2 | — | ❌ به درخواست صاحب پروژه از پنل حذف شده |

نکته‌های مهم:

- **اینباندها:** از صفحه «اینباندها» برای هر پروتکل اینباند بسازید
  (ترنسپورت tcp/ws/grpc/httpupgrade/xhttp و امنیت none/tls/reality).
  روی Altare برای VLESS/VMess/Trojan حالت **ws + tls روی دامنه** را
  بگذارید. SNI و Host روی همان پیش‌فرض بمانند تا کاربر گیج نشود؛
  هرکس خواست از همان‌جا عوض می‌کند. کانفیگ هسته را از
  `GET /api/inbounds/config?engine=singbox` (یا `engine=xray` برای
  xhttp) بگیرید.
- **WireGuard:** شبکه داخلی `10.66.0.0/16` و آدرس سرور `10.66.0.1`
  است؛ زیرشبکه endpoint هسته باید دقیقاً همین باشد. فایل `.conf`
  آماده از صفحه اشتراک کاربر دانلود می‌شود. اگر روی اینترنت مستقیم
  پینگ نداد ولی با VPN دیگر داد، مشکل فیلتر UDP همان اینترنت است، نه
  سرور.
- **MTProto:** سکرت FakeTLS و دامنه SNI در mtg و پنل باید دقیقاً یکی
  باشند؛ لینک آماده از صفحه اشتراک کپی می‌شود.
- کانفیگی که روی این هاست کار نمی‌کند را در ساب‌لینک نگذارید؛ کاربر
  کانفیگ خراب می‌بیند و گیج می‌شود.

## قدم ۶ — دستور شروع (Startup) و ماندگاری

بعد از هر ری‌استارت سندباکس، پروسه‌ها می‌میرند و SSH روی پورت اصلی
برمی‌گردد. دستور شروع (Startup Command) در تنظیمات اپ باید همه‌چیز را
خودکار بالا بیاورد:

1. پروسه SSH آلتار (`altare-sshd`) را بکشد تا پورت اصلی آزاد شود.
2. وارد محیط proot شود و به‌ترتیب nginx، ‏sing-box، ‏mtg، پل
   Shadowsocks و خود AZARAKHSH را با `nohup` بالا بیاورد.
3. سلامت را چک کند (`curl 127.0.0.1:18080/healthz`).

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
Hysteria2 was removed from the panel by owner request. Files persist
across restarts, processes do not: the Startup Command must kill
`altare-sshd` and relaunch nginx/sing-box/mtg/AZARAKHSH from local files
only (never an expiring download link), and never delete the live
binary before a verified replacement exists. Use `bsdtar` for
extraction inside proot. Full protocol status:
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
