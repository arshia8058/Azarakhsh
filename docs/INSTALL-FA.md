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

- `--domain` دامنه عمومی پنل (لینک‌ها با همین ساخته می‌شوند).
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

نصب‌کننده idempotent است: اجرای دوباره پنل و اسکریپت‌ها را به‌روز و
تنظیمات را دوباره اعمال می‌کند، ولی دیتابیس، کلید مخفی، رمز مدیر و
کاربرها را پاک نمی‌کند. اگر دامنه را بعداً ساختید، دوباره با
`--domain` اجرا کنید تا لینک‌ها درست شوند.

## English (short)

One command installs everything on Altare proot or Ubuntu:
prerequisites, panel (SHA256-verified release), pinned cores, nginx,
sync watcher, telemetry agent, settings/inbounds via the panel API,
first user, health check, and a final summary with URL/username/
password/ports. Options: `--domain`, `--ports`, `--admin-user`,
`--version`, `--dry-run`. On Altare, paste the printed Startup
Command once for restart persistence; on Ubuntu a systemd unit is
installed automatically. Hysteria2 stays gated off until a real
phone test passes.
