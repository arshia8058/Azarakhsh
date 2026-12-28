# نصب آذرخش با یک فرمان

فقط همین یک خط را در کنسول Altare (یا هر سرور Ubuntu 22.04/24.04 با
دسترسی root) پیست کنید و Enter بزنید؛ بقیه‌اش خودکار است:

```bash
curl -fsSL https://raw.githubusercontent.com/arshia8058/Azarakhsh/clean/scripts/install-altare.sh | bash
```

نصب‌کننده خودش انجام می‌دهد:

1. تشخیص محیط: سندباکس Altare (proot) یا سرور Ubuntu معمولی.
2. نصب پیش‌نیازها: nginx + ماژول stream، python3، curl، bsdtar و…
3. دانلود آخرین نسخه آذرخش از گیت‌هاب و بررسی SHA256.
4. نصب پنل، اسکریپت‌ها و عامل گزارش‌دهی.
5. دانلود هسته‌ها با نسخه ثابت و بررسی SHA256:
   sing-box، telemt، xray، sudoku، v2ray-plugin.
6. ساخت کانفیگ، کلید مخفی و مدیر اولیه (رمز تصادفی، فقط یک بار
   در پایان چاپ می‌شود و با دسترسی 600 روی سرور ذخیره است).
7. تنظیم nginx (پنل + مسیرهای WebSocket/XHTTP + MTProto با SNI)،
   watcher همگام‌سازی و عامل گزارش‌دهی.
8. تنظیم خودکار پورت‌ها، پروتکل‌ها و اینباندها از راه API پنل و
   ساخت اولین کاربر.
9. بررسی سلامت و چاپ خلاصه: آدرس پنل، نام کاربری، رمز و پورت‌ها.

## اگر دامنه و پورت‌ها را می‌دانید (پیشنهادی)

در Altare اول در **Domains** یک دامنه HTTPS رایگان بسازید و به پورت
اصلی (Primary allocation) وصل کنید، و در **Network** شماره
Allocationها را ببینید. بعد:

```bash
curl -fsSL https://raw.githubusercontent.com/arshia8058/Azarakhsh/clean/scripts/install-altare.sh | bash -s -- --domain panel.example.go.altare.global --ports 27623,27629,27635,27636
```

- `--domain` دامنه عمومی پنل و front با هم (سازگار با قبل).
- `--panel-domain` فقط دامنه پنل؛ `--front-domain` فقط دامنه front
  (لینک‌های دامنه‌ای/SNI با همین ساخته می‌شوند؛ مثلاً هاست‌نیم
  Cloudflare Tunnel). `--direct-host` آی‌پی سرور یا دامنه خودتان
  برای پروتکل‌های UDP/خام (WireGuard/AmneziaWG/Hysteria2/Sudoku/
  SS مستقیم) — دامنه پروکسی `*.go.altare.global` قبول نمی‌شود.
- nginx یک بلوک front جدا روی `127.0.0.1:18081` می‌سازد: فقط
  مسیرهای تولیدشده اینباندها و بقیه 404؛ پنل از هاست‌نیم front
  دیده نمی‌شود. برای Tunnel، هاست‌نیم عمومی front را در داشبورد
  Cloudflare به `http://127.0.0.1:18081` وصل کنید، توکن را در
  `cloudflared.token` کنار نصب (دسترسی 600) بگذارید و باینری
  `cloudflared` را در `cores/cloudflared` قرار دهید؛ نصب‌کننده و
  watcher خودکار اجراش می‌کنند. راهنمای کامل بعد از نصب در
  `CLOUDFLARED.md` کنار نصب است.
- `--ports` پورت‌های تخصیصی به ترتیب؛ اولی پورت اصلی است.
  اگر ندهید، از `SERVER_PORT`/`ALLOCATED_PORTS` خود Altare خوانده
  می‌شود.
- `--admin-user` نام کاربری مدیر (پیش‌فرض `arshia`).
- `--version` نصب نسخه مشخص به‌جای آخرین نسخه.
- `--dry-run` فقط برنامه نصب را چاپ می‌کند و هیچ تغییری نمی‌دهد.

## چیدمان پورت‌ها

| تعداد Allocation | نتیجه |
|---|---|
| ۱ | پنل + VLESS/VMess/Trojan/SS روی دامنه HTTPS و WireGuard روی UDP همان پورت. MTProto/Sudoku/Amnezia خاموش. |
| ۲ | + MTProto و WireGuard روی پورت دوم، AmneziaWG روی UDP پورت اصلی. |
| ۳ | + Shadowsocks مستقیم و AmneziaWG روی پورت سوم. |
| ۴ | + Sudoku روی پورت چهارم. (چیدمان کامل پیشنهادی) |

Hysteria2 همیشه **خاموش** نصب می‌شود و لینکش داده نمی‌شود تا تست
واقعی با گوشی پاس شود؛ بعد از پنل فعالش کنید.

## ماندگاری بعد از ری‌استارت (Altare)

در Altare پروسه‌ها بعد از ری‌استارت سندباکس می‌میرند و فقط
**Startup Command** آن‌ها را برمی‌گرداند. نصب‌کننده خط دقیق را در
پایان چاپ می‌کند (و در `/root/azarakhsh-startup-command.txt` ذخیره
می‌کند)؛ فقط یک بار در **Settings ← Startup Command** پیستش کنید.
این تنها قدم دستی باقی‌مانده است؛ از داخل سندباکس راهی برای تنظیم
خودکارش نیست.

روی سرور Ubuntu معمولی، نصب‌کننده خودش سرویس systemd می‌سازد و
فعال می‌کند؛ قدم دستی لازم نیست.

## اجرای دوباره = آپدیت امن

نصب‌کننده idempotent است: اجرای دوباره پنل و اسکریپت‌ها را به‌روز
می‌کند، ولی دیتابیس، کلید مخفی، رمز مدیر و کاربرها را پاک نمی‌کند.
اجرای دوباره بدون فلگ دامنه/پورت، env قبلی (دامنه پنل/front،
هاست مستقیم، پورت‌ها، مدیر) و تنظیمات پنل را حفظ می‌کند؛ برای
تغییر دامنه یا پورت، همان فلگ را صریح بدهید (مثلاً `--front-domain`).
watcher هم هسته‌های مرده را خودش دوباره اجرا می‌کند.

## English (short)

One command installs everything on Altare proot or Ubuntu:
prerequisites, panel (SHA256-verified release), pinned cores, nginx,
sync watcher, telemetry agent, settings/inbounds via the panel API,
first user, health check, and a final summary with URL/username/
password/ports. Options: `--domain` (panel+front, backcompat),
`--panel-domain`, `--front-domain`, `--direct-host` (server IP for
UDP/raw protocols; proxied go.altare domains are rejected),
`--ports`, `--admin-user`, `--version`, `--dry-run`. A dedicated
nginx front block on 127.0.0.1:18081 serves generated routes + 404
only (no panel); point a Cloudflare Tunnel public hostname for the
front domain at http://127.0.0.1:18081 and drop the token in
cloudflared.token (see generated CLOUDFLARED.md). Bare re-runs
preserve existing env/domains/ports and panel settings. On Altare,
paste the printed Startup
Command once for restart persistence; on Ubuntu a systemd unit is
installed automatically. Hysteria2 stays gated off until a real
phone test passes.
