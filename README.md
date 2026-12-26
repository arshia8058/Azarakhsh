<p align="center">
  <img src="frontend/public/logo.svg" alt="AZARAKHSH logo" width="120" height="120">
</p>

<h1 align="center">AZARAKHSH</h1>

<p align="center">
  پنل مستقل مدیریت VPN و Proxy — سبک، فارسی، بدون آمار ساختگی<br>
  <a href="#نصب-روی-ubuntu-2204--2404">نصب روی Ubuntu</a> ·
  <a href="docs/altare/README.md">آموزش Altare</a> ·
  <a href="docs/PROTOCOLS.md">وضعیت پروتکل‌ها</a> ·
  <a href="#english">English</a>
</p>

## AZARAKHSH چیست؟

AZARAKHSH یک پنل مدیریت مستقل و از صفر ساخته‌شده برای VPN/Proxy است:
بک‌اند **Rust + Axum + Tokio + SQLx + SQLite (WAL)**، فرانت‌اند
**React + TypeScript + Tailwind** با طراحی Premium Dark (مشکی و سبز نئونی)،
فارسی راست‌چین به‌صورت پیش‌فرض و English چپ‌چین با یک کلیک.

هدف AZARAKHSH یک داشبورد قشنگِ نمایشی نیست؛ هر دکمه و هر عدد باید به
بک‌اند واقعی وصل باشد: مدیریت کاربر، لینک اشتراک، صفحه اختصاصی هر کاربر،
تولید کانفیگ پروتکل‌ها و اینباندها، تشخیص کشور سرور، بررسی سلامت، بکاپ/بازیابی و
اعلان تلگرام — همه با داده واقعی دیتابیس و سرور، بدون آمار ساختگی.

> ⚠️ **وضعیت صادقانه (قبل از استفاده بخوانید):**
> نصب‌کننده فقط خودِ پنل را نصب می‌کند و **هیچ هسته پروکسی/VPN نصب
> نمی‌کند**؛ هسته (sing-box و…) را اپراتور جداگانه راه می‌اندازد و پنل
> کانفیگ سرور/کلاینت تولید می‌کند. ایجنت شمارش ترافیک از هسته
> ([agent/](agent/README.md)) ساخته شده ولی هنوز روی سرور واقعی زنده
> تأیید نشده است. جزئیات و وضعیت تست واقعی هر پروتکل:
> [docs/PROTOCOLS.md](docs/PROTOCOLS.md)

## فهرست

- [قابلیت‌ها](#قابلیتها)
- [پیش‌نیازها](#پیشنیازها)
- [نصب روی Ubuntu 22.04 / 24.04](#نصب-روی-ubuntu-2204--2404)
- [اولین ورود و ساخت مدیر](#اولین-ورود-و-ساخت-مدیر)
- [گشت‌وگذار در پنل](#گشتوگذار-در-پنل)
- [مدیریت کاربران](#مدیریت-کاربران)
- [لینک اشتراک و صفحه اختصاصی کاربر](#لینک-اشتراک-و-صفحه-اختصاصی-کاربر)
- [تشخیص کشور سرور و پرچم در کانفیگ‌ها](#تشخیص-کشور-سرور-و-پرچم-در-کانفیگها)
- [بررسی سلامت سرورها (Health Check)](#بررسی-سلامت-سرورها-health-check)
- [پروتکل‌ها](#پروتکلها)
- [حالت تک‌پورت و Altare](docs/altare/README.md)
- [بکاپ و بازیابی](#بکاپ-و-بازیابی)
- [ربات تلگرام](#ربات-تلگرام)
- [نکته‌های امنیتی](#نکتههای-امنیتی)
- [رفع اشکال](#رفع-اشکال)
- [پرسش‌های متداول](#پرسشهای-متداول)
- [محدودیت‌های فعلی](#محدودیتهای-فعلی)
- [مستندات بیشتر](#مستندات-بیشتر)
- [English](#english)

## قابلیت‌ها

- **داشبورد واقعی:** تعداد کاربران (کل/فعال/غیرفعال/منقضی)، ترافیک مصرفی و
  باقی‌مانده، CPU/RAM/Disk و آپتایم واقعی سرور از `/proc`، وضعیت
  سرویس‌ها و پروتکل‌ها، نمودار ترافیک ۱۴ روزه، رویدادهای اخیر و هشدارها.
- **مدیریت کامل کاربر:** ساخت/ویرایش/حذف، فعال/غیرفعال، تمدید اشتراک،
  افزودن حجم، ریست مصرف، تاریخ انقضا و سقف حجم، جستجو/فیلتر/صفحه‌بندی،
  عملیات گروهی، صفحه جزئیات هر کاربر با کانفیگ‌ها و تاریخچه فعالیت.
- **لینک اشتراک اختصاصی:** توکن غیرقابل‌حدس (هش‌شده در دیتابیس)،
  تولید مجدد (rotate) و ابطال (revoke)، خروجی استاندارد base64 برای
  کلاینت‌ها + هدر `Subscription-Userinfo`، و **صفحه اختصاصی کاربر** در
  مرورگر با کپی دانه‌دانه هر کانفیگ و QR.
- **پروتکل‌ها و اینباندها:** VLESS، VMess، Trojan و Shadowsocks با
  اینباندهای قابل‌ساخت مثل پنل‌های حرفه‌ای (ترنسپورت
  tcp/ws/grpc/httpupgrade/xhttp و امنیت none/tls/reality)، به‌علاوه
  WireGuard و ‏MTProto (پروکسی تلگرام) و Hysteria2 قفل‌دار
  (پیش‌فرض خاموش و تأییدنشده؛ تا تست واقعی روی گوشی لینک نمی‌آید).
  SNI و Host
  روی پیش‌فرض می‌مانند و هرکس خواست از بخش اینباند عوض می‌کند.
- **تشخیص خودکار کشور سرور** از IP عمومی (GeoIP) با پرچم در نام همه
  کانفیگ‌ها، کش در دیتابیس و امکان اصلاح دستی توسط مدیر.
- **بررسی سلامت واقعی:** تست TCP هم‌زمان و مستقل برای هر پروتکل با
  تایم‌اوت مشخص، تأخیر، زمان آخرین بررسی و دلیل خطا.
- **بکاپ/بازیابی:** اسنپ‌شات دیتابیس با مانیفست SHA-256، اعتبارسنجی قبل
  از بازیابی، بازیابی اتمیک با بکاپ ایمنی و تاریخچه عملیات.
- **اپراتورها و سطح دسترسی (RBAC):** نقش‌های owner/admin/operator/viewer
  با سهمیه و جداسازی کاربران هر اپراتور در بک‌اند.
- **ایجنت ترافیک هسته:** [agent/](agent/README.md) اتصال‌ها و مصرف واقعی
  sing-box را به پنل گزارش می‌کند و لیست قطع اتصال را اجرا می‌کند
  (هنوز تأیید زنده روی سرور واقعی ندارد).
- **اعلان تلگرام:** ساخت کاربر، بکاپ و رویدادهای مهم؛ تست اتصال از پنل.
- **امنیت:** رمز با Argon2id، سشن سمت سرور (توکن هش‌شده، کوکی
  HttpOnly+SameSite)، محافظت CSRF روی همه عملیات تغییردهنده، محدودیت
  نرخ ورود، کوئری‌های پارامتری (ضد SQL Injection)، اعتبارسنجی ورودی،
  لاگ حسابرسی (Audit)، هیچ ورودی کاربر مستقیم وارد Shell نمی‌شود.
- **سبک:** یک باینری حدود ۱۴MB، فرانت‌اند استاتیک حدود ۳۲۸KB، SQLite
  WAL — طراحی‌شده برای ۱ هسته CPU، ۱ گیگابایت RAM و حدود ۱۰۰ کاربر.

## پیش‌نیازها

- Ubuntu **22.04** یا **24.04** (معماری x86_64 یا arm64)
- حداقل ۵۱۲ مگابایت RAM (پیشنهاد: ۱ گیگابایت)، ۱ هسته CPU
- حداقل ۱ گیگابایت فضای خالی دیسک
- دسترسی root (sudo) و systemd
- برای بیلد از سورس: Rust stable و Node.js (فقط ابزار بیلد فرانت‌اند؛
  بک‌اند Node.js نیست)

## نصب با یک فرمان (Altare و Ubuntu)

همین یک خط را در کنسول Altare یا سرور Ubuntu پیست کنید؛ پیش‌نیازها،
پنل، هسته‌ها، nginx و تنظیمات همه خودکار نصب می‌شوند:

```bash
curl -fsSL https://raw.githubusercontent.com/arshia8058/Azarakhsh/clean/scripts/install-altare.sh | bash
```

آموزش کامل، گزینه‌ها (`--domain`، `--ports`) و چیدمان پورت‌ها:
[docs/INSTALL-FA.md](docs/INSTALL-FA.md)

## نصب روی Ubuntu 22.04 / 24.04

> روی **Altare** (Sandbox رایگان) نصب فرق دارد و آموزش کامل جداگانه
> دارد: [docs/altare/README.md](docs/altare/README.md) — ساخت سندباکس،
> پورت‌های Allocation، دامنه HTTPS رایگان، Startup و چیدمان
> پروتکل‌ها. بقیه این بخش برای سرور واقعی Ubuntu است.

### قدم ۰ — آماده‌سازی سرور

```bash
sudo apt-get update && sudo apt-get upgrade -y
# ابزار بیلد (اگر باینری آماده ندارید): Rust و Node.js
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
# Node.js 20+ از nodesource یا nvm نصب کنید (فقط برای بیلد فرانت‌اند)
```

### قدم ۱ — بیلد

```bash
git clone https://github.com/arshia8058/Azarakhsh.git
cd Vireon
git checkout clean

# بک‌اند
cd backend && cargo build --release && cd ..

# فرانت‌اند
cd frontend && npm install && npm run build && cd ..
```

خروجی‌ها: `backend/target/release/vireon` و `frontend/dist`.

### قدم ۲ — نصب

```bash
sudo bash installer/install.sh
```

نصب‌کننده مسیر باینری و فرانت‌اند را خودکار پیدا می‌کند. اگر جای دیگری
هستند:

```bash
sudo VIREON_BINARY_PATH=/path/to/vireon \
     VIREON_FRONTEND_DIR=/path/to/dist \
     bash installer/install.sh
```

تنظیمات رایج نصب (متغیر محیطی):

| متغیر | پیش‌فرض | توضیح |
|---|---|---|
| `VIREON_PANEL_PORT` | `8080` | پورت TCP پنل |
| `VIREON_PANEL_BIND` | `0.0.0.0` | آدرس bind پنل |
| `VIREON_DOMAIN` | — | دامنه عمومی (فقط برای چاپ آدرس ورود) |
| `VIREON_ADMIN_USERNAME` | `admin` | نام کاربری مدیر اولیه |
| `VIREON_ADMIN_PASSWORD` | تصادفی | رمز مدیر؛ اگر خالی باشد ساخته و یک‌بار چاپ می‌شود |
| `VIREON_ENABLED_PORTS` | — | پورت‌های اضافه فایروال، مثل `"443/tcp 8443/udp"` |

نصب از روی ریلیز هم پشتیبانی می‌شود (`VIREON_RELEASE_URL` +
`VIREON_RELEASE_SHA256` الزامی) ولی هنوز ریلیز رسمی منتشر نشده است.
جزئیات کامل: [docs/INSTALL.md](docs/INSTALL.md)

### نصب‌کننده چه کار می‌کند؟

1. سیستم‌عامل، معماری و منابع را بررسی می‌کند.
2. فقط وابستگی‌های پایه را نصب می‌کند
   (`ca-certificates curl tar gzip openssl sqlite3 iproute2`) —
   **هیچ هسته پروکسی/VPN نصب نمی‌شود.**
3. کاربر سیستمی `vireon` (بدون لاگین) و پوشه‌های `/opt/vireon`،
   `/etc/vireon`، `/var/lib/vireon` را می‌سازد.
4. باینری و فرانت‌اند را نصب می‌کند (نسخه قبلی با پسوند `.prev` می‌ماند).
5. کانفیگ `/etc/vireon/config.toml` و کلید مخفی را فقط اگر وجود نداشته
   باشند می‌سازد؛ اجرای دوباره هیچ‌وقت کانفیگ، دیتابیس یا رمز مدیر را
   بازنویسی نمی‌کند.
6. یونیت systemd سخت‌گیرانه `vireon.service` را نصب می‌کند (کاربر
   غیرروت، `NoNewPrivileges`، `ProtectSystem=strict`، `PrivateTmp`،
   سقف حافظه/CPU).
7. مهاجرت دیتابیس (`vireon migrate`) و ساخت مدیر اولیه
   (`vireon create-admin`) را انجام می‌دهد.
8. فقط اگر ufw از قبل فعال باشد پورت پنل و `VIREON_ENABLED_PORTS` را باز
   می‌کند؛ خودش ufw را فعال نمی‌کند.
9. سرویس را روشن می‌کند، سلامت را با `GET /healthz` چک می‌کند و اطلاعات
   ورود اولیه را چاپ می‌کند.

### مدیریت سرویس با vireonctl

```bash
sudo vireonctl status                   # وضعیت سرویس، نسخه و سلامت
sudo vireonctl logs -n 100              # لاگ‌ها (-f برای دنبال‌کردن زنده)
sudo vireonctl backup                   # بکاپ در /var/lib/vireon/backups
sudo vireonctl restore <file>           # بازیابی (تایپ RESTORE؛ اول بکاپ ایمنی)
sudo vireonctl update                   # به‌روزرسانی (اول بکاپ؛ برگشت خودکار در خطا)
sudo vireonctl repair                   # اصلاح کاربر/پوشه/دسترسی/یونیت و ری‌استارت
sudo vireonctl uninstall                # حذف پنل، نگه‌داشتن داده و بکاپ‌ها (تایپ UNINSTALL)
sudo vireonctl uninstall --purge-data   # حذف کامل داده‌ها (تأیید دوم: تایپ PURGE)
```

به‌روزرسانی از `VIREON_BINARY_PATH` (باینری محلی) یا
`VIREON_RELEASE_URL` + `VIREON_RELEASE_SHA256` انجام می‌شود؛ اول بکاپ
می‌گیرد و اگر نسخه جدید سالم بالا نیاید خودکار به باینری قبلی برمی‌گردد.
حذف (uninstall) بدون `--purge-data` هرگز داده و بکاپ‌ها را پاک نمی‌کند.

### فرمان‌های خود باینری

```text
vireon [--version | --help]
vireon serve        [--config PATH]
vireon migrate      [--config PATH]
vireon create-admin [--config PATH] --username NAME
                    (password from VIREON_ADMIN_PASSWORD env var)
vireon backup       [--config PATH] --output FILE
vireon restore      [--config PATH] --input FILE
```

بدون هیچ آرگومانی، `serve` با تنظیمات محیطی/پیش‌فرض اجرا می‌شود.
رمز مدیر همیشه از متغیر محیطی `VIREON_ADMIN_PASSWORD` خوانده می‌شود،
نه از خط فرمان (تا در لیست پروسه‌ها دیده نشود).

## اولین ورود و ساخت مدیر

در پایان نصب، آدرس پنل و نام کاربری/رمز مدیر چاپ می‌شود. رمز تصادفی فقط
همان یک‌بار نشان داده می‌شود؛ ذخیره‌اش کنید و بعد از اولین ورود عوضش
کنید.

اگر مدیر اولیه ساخته نشده باشد، پنل در اولین باز شدن صفحه
«راه‌اندازی مدیر» را نشان می‌دهد، یا دستی:

```bash
sudo VIREON_ADMIN_PASSWORD='رمز-قوی-شما' \
  /opt/vireon/bin/vireon create-admin \
  --config /etc/vireon/config.toml --username admin
```

`create-admin` هرگز رمز مدیر موجود را ریست نمی‌کند.

> پنل به‌صورت HTTP روی پورت انتخابی بالا می‌آید. قبل از در دسترس
> قراردادن در اینترنت حتماً پشت HTTPS (ریورس‌پروکسی Nginx/Caddy)
> قرارش دهید — [docs/SECURITY.md](docs/SECURITY.md)

## گشت‌وگذار در پنل

منوی کناری پنل (فارسی RTL پیش‌فرض، English LTR قابل‌تغییر):

| بخش | چه کاری می‌کند |
|---|---|
| داشبورد | آمار کاربران و ترافیک، CPU/RAM/Disk واقعی، نمودار ۱۴ روزه، رویدادها و هشدارها |
| کاربران | فهرست، جستجو/فیلتر، ساخت و مدیریت کاربر، عملیات گروهی |
| جزئیات کاربر | اطلاعات اشتراک، کانفیگ‌ها، مصرف، وضعیت، تاریخچه فعالیت، لینک اشتراک قابل‌کپی |
| پروتکل‌ها و اینباندها | فعال/غیرفعال و تنظیمات هر پروتکل و اینباند (پورت، ترنسپورت، امنیت، مسیر، هاست و SNI پیش‌فرض و قابل‌تغییر)، دکمه بررسی سلامت و وضعیت/تأخیر/خطای هر پروتکل |
| اشتراک‌ها | فهرست اشتراک‌ها، نمایش لینک با تولید مجدد (rotate-to-reveal)، ابطال لینک |
| سرور | وضعیت سرور، منابع، آپتایم، لاگ‌ها، سلامت |
| پشتیبان‌گیری | ساخت/اعتبارسنجی/بازیابی/دانلود/حذف بکاپ و تاریخچه |
| تنظیمات | هاست عمومی سرور، کشور/پرچم (تشخیص خودکار + اصلاح دستی)، تلگرام |
| رویدادها و ممیزی | لاگ حسابرسی عملیات مدیر |

همه صفحات به API واقعی وصل‌اند و داده ساختگی نمایش نمی‌دهند. رابط روی
موبایل هم قابل‌استفاده است.

## مدیریت کاربران

- **ساخت کاربر:** نام کاربری، سقف حجم (گیگابایت) و مدت (روز)؛ برای هر
  کاربر به‌صورت خودکار اعتبارنامه جدا برای هر پروتکل ساخته می‌شود
  (UUID برای VLESS/VMess، رمز برای Trojan/Shadowsocks،
  کلید WireGuard، سکرت MTProto).
- **عملیات تکی:** ویرایش، فعال/غیرفعال، تمدید مدت، افزودن حجم، ریست
  مصرف، حذف.
- **عملیات گروهی:** انتخاب چند کاربر و اعمال یکجا (مثلاً تمدید یا
  غیرفعال‌سازی).
- **جستجو و فیلتر** بر اساس نام و وضعیت، با صفحه‌بندی.
- **صفحه جزئیات:** وضعیت اشتراک، مصرف و باقی‌مانده، انقضا، کانفیگ‌های
  کاربر و تاریخچه فعالیت.
- وضعیت کاربر (فعال/منقضی/غیرفعال/تمام‌شدن حجم) از دیتابیس واقعی
  محاسبه می‌شود و در صفحه اشتراک و خروجی ساب‌لینک اعمال می‌شود.

## لینک اشتراک و صفحه اختصاصی کاربر

هر کاربر یک لینک اختصاصی با توکن غیرقابل‌حدس دارد:

```text
https://your-panel.example/sub/<token>
```

همین یک لینک دو رفتار دارد (مذاکره محتوا):

- **در کلاینت** (v2rayNG، Streisand، Hiddify و…): خروجی استاندارد
  base64 از همه کانفیگ‌های فعال + هدر `Subscription-Userinfo`
  (مصرف/سقف/انقضا) برای نمایش داخل کلاینت.
- **در مرورگر:** صفحه اختصاصی همان کاربر با طراحی Premium Dark و
  راست‌چین، بدون نیاز به ورود به پنل مدیریت:
  - نام کاربری و وضعیت حساب (فعال/منقضی/غیرفعال)
  - حجم کل، مصرف‌شده، باقی‌مانده و درصد مصرف با نوار پیشرفت
  - تاریخ شروع، تاریخ انقضا و روزهای باقی‌مانده
  - تعداد کانفیگ‌های فعال و فهرست سرور/لوکیشن با پرچم کشور
  - **کارت جدا برای هر کانفیگ** با دکمه «کپی کانفیگ» (کپی دانه‌دانه،
    مثل پنل‌های حرفه‌ای)، دکمه QR برای اسکن با گوشی، دکمه «کپی همه
    کانفیگ‌ها» و «کپی لینک اشتراک»

نکته‌های مهم:

- اطلاعات مصرف و انقضا مستقیم از دیتابیس خوانده می‌شود؛ نه کش قدیمی و
  نه عدد ساختگی. اطلاعات حساس مدیریتی در صفحه نمایش داده نمی‌شود.
- توکن در دیتابیس **هش‌شده** ذخیره می‌شود؛ به همین دلیل لینک فقط هنگام
  ساخت/تولید مجدد (rotate) نمایش داده می‌شود. اگر لینک را گم کردید، از
  صفحه «اشتراک‌ها» یا جزئیات کاربر دوباره تولیدش کنید (لینک قبلی باطل
  می‌شود).
- ابطال (revoke) لینک را فوراً از کار می‌اندازد.
- برای اجبار دستی: `?format=html` صفحه و `?format=raw` خروجی خام.
- اطلاعات عمومی JSON هم در `GET /api/sub/<token>/info` هست.

## تشخیص کشور سرور و پرچم در کانفیگ‌ها

- کشور از **IP عمومی سرور** تشخیص داده می‌شود (GeoIP: اول ipwho.is،
  بعد ipapi.co به‌عنوان جایگزین، با تایم‌اوت ۵ ثانیه)؛ هرگز از روی نام
  سرور یا hostname حدس زده نمی‌شود.
- نتیجه (کشور، شهر، پرچم، IP، زمان بررسی) در دیتابیس کش می‌شود تا
  درخواست اضافه زده نشود.
- اگر GeoIP در دسترس نباشد، وضعیت **Unknown** نمایش داده می‌شود، نه
  کشور حدسی.
- مدیر می‌تواند در «تنظیمات» کشور را **دستی اصلاح** کند؛ اصلاح دستی بر
  تشخیص خودکار اولویت دارد و تشخیص خودکار آن را بازنویسی نمی‌کند
  (مگر با force).
- نام همه کانفیگ‌ها یکسان و از اطلاعات واقعی سرور ساخته می‌شود:

```text
🇳🇱 Netherlands | VLESS
🇸🇪 Sweden | Trojan
🇩🇪 Germany | Shadowsocks
```

این نام در همه پروتکل‌ها اعمال می‌شود (از جمله فیلد `ps` در VMess و
نام WireGuard) و طوری encode می‌شود که فرمت لینک و سازگاری کلاینت‌ها
خراب نشود. تنها استثنا MTProto است: لینک `tg://` فیلد نام استاندارد
ندارد. با تغییر کشور سرور، کانفیگ‌های جدید با نام جدید ساخته می‌شوند.

تشخیص از پنل: تنظیمات ← کارت کشور/پرچم ← دکمه تشخیص؛ یا از API:
`POST /api/server/geo/detect` (نیازمند ورود مدیر و CSRF).

## بررسی سلامت سرورها (Health Check)

در صفحه «پروتکل‌ها» دکمه بررسی سلامت، برای هر پروتکل یک تست واقعی
انجام می‌دهد (`GET /api/server/health-check`):

- تست **TCP connect** هم‌زمان و مستقل برای هر پروتکل، با تایم‌اوت
  مشخص ۳ ثانیه؛ نتیجه یک پروتکل روی بقیه اثر نمی‌گذارد.
- برای هر پروتکل: Online/Offline، تأخیر (ms)، آخرین زمان بررسی، نوع
  تست و دلیل خطا در صورت عدم اتصال.
- این تست ICMP ping نیست؛ مسدود بودن ICMP باعث Offline اعلام‌شدن سرور
  نمی‌شود.
- صادقانه: برای پروتکل UDP ‏(WireGuard) تست TCP فقط
  رسیدن به پورت را نشان می‌دهد و اثبات سلامت UDP یا هندشیک پروتکل
  نیست. سلامت واقعی پروتکل را با اتصال کلاینت بسنجید.

## پروتکل‌ها

پورت‌ها و تنظیمات پیش‌فرض هر پروتکل (همه از صفحه «پروتکل‌ها» قابل‌تغییرند:
پورت، ترنسپورت، امنیت، مسیر، هاست اختصاصی):

| پروتکل | پورت پیش‌فرض | ترنسپورت | امنیت پیش‌فرض | هسته |
|---|---|---|---|---|
| VLESS | 443 | TCP (ws/grpc/xhttp/tcp) | TLS | sing-box |
| VMess | 8443 | TCP (ws و…) | TLS | sing-box |
| Trojan | 8444 | TCP (ws/tcp) | TLS | sing-box |
| Shadowsocks | 8388 | TCP/UDP | — (رمزنگاری داخلی، chacha20-ietf-poly1305) | sing-box |
| WireGuard | 51820 | UDP | — (رمزنگاری داخلی) | sing-box endpoint / ابزار استاندارد |
| MTProto | 8446 | TCP | FakeTLS | سرویس مستقل (مثل mtg) |
| Hysteria2 (قفل‌دار) | 8445 | UDP | TLS | sing-box |

Hysteria2 قفل‌دار است: پیش‌فرض خاموش/تأییدنشده و تا تست واقعی
روی گوشی و تیک «تأیید شده» هیچ لینکی در اشتراک نمی‌آید (پورت
پیش‌فرض عمومی 8445/UDP). برای
VLESS/VMess/Trojan/Shadowsocks می‌توانید از صفحه **«اینباندها»** چند
اینباند با ترنسپورت tcp/ws/grpc/httpupgrade/xhttp و امنیت
none/tls/reality بسازید؛ اینباندهای فعال مستقیم در ساب‌لینک می‌آیند و
کانفیگ هسته از `GET /api/inbounds/config?engine=singbox` یا
`engine=xray` (برای xhttp) گرفته می‌شود. SNI و Host پیش‌فرض‌اند و
قابل‌تغییر.

> نصب‌کننده هیچ‌کدام از هسته‌ها را نصب نمی‌کند. پنل برای هر پروتکل
> کانفیگ سرور (sing-box) و لینک کلاینت تولید و اعتبارسنجی ساختاری
> می‌کند؛ راه‌اندازی هسته و باز کردن پورت‌ها در فایروال/پرووایدر با
> اپراتور است. وضعیت تست واقعی هر پروتکل: [docs/PROTOCOLS.md](docs/PROTOCOLS.md)

### VLESS

- اعتبارنامه هر کاربر: UUID جدا.
- ترنسپورت‌های رایج: WebSocket پشت دامنه و HTTPS (بهترین گزینه برای
  هاست‌های تک‌پورت)، gRPC، XHTTP و TCP مستقیم.
- برای حالت WS: هاست = دامنه پنل، پورت 443، امنیت TLS، مسیر دلخواه
  (مثل `/vireon-vless`) و ریورس‌پروکسی همان مسیر به اینباند محلی هسته.
- کلاینت‌ها: v2rayNG و NekoBox (اندروید)، Streisand و Shadowrocket
  (iOS)، v2rayN و sing-box (دسکتاپ).

### VMess

- اعتبارنامه: UUID جدا؛ لینک خروجی base64 استاندارد با نام
  «پرچم کشور | VMESS» در فیلد `ps`.
- مثل VLESS با WS/TLS پشت دامنه بهترین سازگاری را دارد.
- کلاینت‌ها: همان کلاینت‌های VLESS.

### Trojan

- اعتبارنامه: رمز جدا برای هر کاربر؛ TLS ذاتی پروتکل است.
- با WS پشت دامنه/HTTPS یا TCP مستقیم با گواهی واقعی کار می‌کند.
- کلاینت‌ها: همان کلاینت‌های VLESS.

### Shadowsocks

- متد پیش‌فرض: `chacha20-ietf-poly1305`، رمز جدا برای هر کاربر.
- سبک و سریع و به‌صورت پیش‌فرض فعال است؛ روی Altare روی پورت اصلی
  (UDP مستقیم + TCP از راه WebSocket) راه افتاده است.
- کلاینت‌ها: Shadowsocks رسمی، v2rayNG، Streisand، sing-box.

### WireGuard

- برای هر کاربر کلید و آدرس جدا ساخته می‌شود؛ شبکه داخلی
  `10.66.0.0/16` و آدرس سرور `10.66.0.1` است. اگر هسته را دستی کانفیگ
  می‌کنید، زیرشبکه endpoint باید دقیقاً همین باشد؛ ناسازگاری زیرشبکه
  (مثلاً `10.66.66.1/24`) مسیریابی برگشت را خراب می‌کند و هندشیک کامل
  نمی‌شود.
- پورت UDP باید از اینترنت باز باشد.
- کلاینت‌ها: اپ رسمی WireGuard، Hiddify، sing-box. کانفیگ WireGuard
  علاوه بر لینک، به‌صورت فایل `.conf` هم قابل‌استفاده است.

### MTProto (پروکسی تلگرام)

- سکرت FakeTLS جدا برای هر کاربر؛ لینک آماده برای تلگرام:
  `https://t.me/proxy?server=<host>&port=<port>&secret=<secret>`
- سرویس MTProto (مثل mtg) جدا از sing-box اجرا می‌شود و سکرت آن باید
  دقیقاً با سکرت تولیدشده در پنل یکی باشد؛ دامنه FakeTLS (SNI) هم باید
  در هر دو طرف یکی باشد.
- روی هاست تک‌پورت با مسیریابی SNI در nginx stream کنار بقیه
  پروتکل‌ها کار می‌کند (بخش بعدی).

## حالت تک‌پورت و Altare

بعضی هاست‌های رایگان/ارزان (مثل Altare Sandbox) فقط پورت‌های
**Allocation** تصادفی (25xxx) را به اینترنت وصل می‌کنند و پورت دلخواه
(443/8443/8080/51820) قابل‌انتخاب نیست؛ 443 فقط از راه دامنه HTTPS
رایگان (TCP) هست. آموزش کامل قدم‌به‌قدم Altare — ساخت سندباکس،
Allocation و پورت دوم، دامنه، نصب دستی، Startup و رفع اشکال — در
پوشه جداگانه است: **[docs/altare/README.md](docs/altare/README.md)**

خلاصه چیدمان اثبات‌شده روی Altare:

- **VLESS / VMess / Trojan:** روی دامنه HTTPS با WebSocket و TLS ✅
- **MTProto:** روی پورت اصلی TCP با مسیریابی SNI ✅
- **Shadowsocks:** روی پورت اصلی (UDP مستقیم + TCP از راه WebSocket) ✅
- **WireGuard:** مستقیم روی UDP پورت دوم؛ سرور سالم است ولی بعضی
  اینترنت‌ها UDP پورت بالا را می‌بندند ⚠️
- **Hysteria2:** قفل‌دار روی UDP پورت 25167؛ هنوز روی گوشی تأیید نشده و تا آن موقع لینک نمی‌آید.

## بکاپ و بازیابی

- از پنل: بخش «پشتیبان‌گیری» — ساخت، اعتبارسنجی، دانلود، بازیابی و حذف
  بکاپ، با تاریخچه عملیات.
- از خط فرمان:

```bash
sudo vireonctl backup                 # بکاپ در /var/lib/vireon/backups
sudo vireonctl restore <file>         # تایپ RESTORE لازم است
```

- بکاپ شامل اسنپ‌شات دیتابیس و مانیفست SHA-256 است؛ قبل از بازیابی
  سلامت آن بررسی می‌شود و بازیابی اتمیک است (قبلش بکاپ ایمنی از وضعیت
  فعلی گرفته می‌شود تا بازیابی ناقص داده را خراب نکند).
- بکاپ‌ها را بیرون از سرور هم نگه دارید و مثل رمز از آن‌ها محافظت کنید؛
  حاوی داده کاربران و سکرت پروتکل‌ها هستند. بازیابی را قبل از نیاز
  واقعی یک‌بار تست کنید.

## ربات تلگرام

در «تنظیمات» توکن ربات و Chat ID را وارد کنید و با دکمه تست، اتصال را
بررسی کنید. اعلان‌های فعلی: ساخت کاربر و ساخت بکاپ (و رویدادهای مهم
مشابه). توکن در API ماسک نمایش داده می‌شود.

> محدودیت صادقانه: توکن تلگرام فعلاً در دیتابیس بدون رمزنگاری ذخیره
> می‌شود؛ از بکاپ‌ها و دسترسی به سرور محافظت کنید.

## نکته‌های امنیتی

- پنل HTTP است؛ قبل از انتشار در اینترنت پشت HTTPS (Nginx/Caddy)
  بگذارید یا پورت را به IPهای مطمئن محدود کنید.
- رمز مدیر را بعد از اولین ورود عوض کنید و رمز طولانی و یکتا بگذارید.
- نصب‌کننده فقط وقتی ufw از قبل فعال باشد قانون اضافه می‌کند و فقط
  پورت پنل و پورت‌هایی را که خودتان در `VIREON_ENABLED_PORTS` گفته‌اید
  باز می‌کند؛ فعال‌کردن هر پروتکل یعنی باز کردن آگاهانه پورتش.
- سرویس پنل با کاربر غیرروت و یونیت systemd سخت‌گیرانه اجرا می‌شود؛
  هیچ ورودی کاربر مستقیم وارد Shell نمی‌شود.
- لینک اشتراک هر کاربر مثل رمز اوست؛ اگر لو رفت، rotate یا revoke
  کنید.
- جزئیات کامل و مسئولیت‌های اپراتور: [docs/SECURITY.md](docs/SECURITY.md)

## رفع اشکال

### همه کانفیگ‌ها پینگ ‎-1 می‌دهند

1. اول سلامت پنل: `sudo vireonctl status` و `vireonctl logs -n 100`.
2. پورت کانفیگ واقعاً از اینترنت باز است؟ روی هاست تک‌پورت، کانفیگ با
   پورت جدا (443/8443/51820 و…) هرگز وصل نمی‌شود؛ پروفایل تک‌پورت را
   اعمال کنید.
3. هسته (sing-box/mtg) واقعاً در حال اجراست و کانفیگ تولیدشده پنل را
   گرفته؟ پنل به‌تنهایی ترافیک عبور نمی‌دهد.
4. هاست/دامنه در تنظیمات پروتکل درست است؟ بعد از تغییر تنظیمات،
   ساب‌لینک را در کلاینت به‌روز کنید (یا rotate کنید).

### گاهی همه پینگ می‌دهند، گاهی هیچ‌کدام

- پینگ کلاینت معمولاً تست TCP تا هاست:پورت است، نه سلامت پروتکل.
  ناپایداری هم‌زمان همه یعنی مشکل مشترک: DNS، مسیر شبکه، ریورس‌پروکسی
  یا خود سرور — نه تک‌تک پروتکل‌ها.
- از دکمه بررسی سلامت پنل استفاده کنید؛ تست هر پروتکل مستقل است و
  دلیل خطا را نشان می‌دهد.
- اگر فقط پروتکل‌های UDP خراب‌اند و WSها سالم‌اند، مشکل UDP است
  (مورد بعدی).

### WireGuard وصل نمی‌شود ولی VLESS کار می‌کند

1. باز بودن **UDP** پورت را بررسی کنید؛ خیلی از هاست‌ها و شبکه‌ها UDP
   پورت‌های بالا را فیلتر می‌کنند. TCP سالم دلیل سلامت UDP نیست.
2. با یک VPN دیگر تست کنید: اگر آن‌جا پینگ داد، سرور سالم است و
   اینترنت مستقیم UDP را می‌بندد؛ روی آن شبکه کانفیگ‌های WS/TLS روی
   443 راه‌حل‌اند.
3. زیرشبکه endpoint هسته باید `10.66.0.1/16` باشد و کلید عمومی کاربر
   در کانفیگ هسته باشد.

### پروکسی تلگرام کار نمی‌کند

- سکرت mtg با سکرت پنل و دامنه FakeTLS (SNI) در هر دو طرف یکی باشد.
- روی تک‌پورت، مسیریابی SNI در nginx stream باید دامنه FakeTLS را به
  mtg برساند؛ اگر SNI اشتباه باشد ترافیک به پنل می‌رود و تلگرام وصل
  نمی‌شود.
- لینک را از صفحه اشتراک تازه کپی کنید؛ لینک قدیمی بعد از rotate باطل
  است.

### ساب‌لینک خطا می‌دهد یا صفحه اشتراک باز نمی‌شود

- `subscription not found` یعنی توکن باطل شده (rotate/revoke)؛ لینک
  جدید از پنل بگیرید.
- اگر مرورگر به‌جای صفحه، متن base64 نشان می‌دهد با `?format=html`
  باز کنید؛ اگر کلاینت صفحه HTML می‌گیرد `?format=raw` را امتحان کنید.
- اگر مسیر `/sub/` در ریورس‌پروکسی به جای دیگری (مثلاً فایل استاتیک
  پنل دیگری) اشاره کند، صفحه پنل نمی‌رسد؛ مسیر باید به خود AZARAKHSH
  پروکسی شود.

### پنل بالا نمی‌آید

```bash
sudo vireonctl status
sudo vireonctl logs -n 100
sudo vireonctl repair
curl http://127.0.0.1:8080/healthz
```

پورت اشغال است؟ نصب‌کننده را با `VIREON_PANEL_PORT` جدید دوباره اجرا
کنید و پورت را در `/etc/vireon/config.toml` و `/etc/vireon/vireon.env`
هماهنگ کنید.

## پرسش‌های متداول

**آیا AZARAKHSH خودش VPN است؟**
نه؛ پنل مدیریت است. کانفیگ سرور و کلاینت تولید می‌کند و کاربران و
اشتراک‌ها را مدیریت می‌کند؛ هسته عبور ترافیک (sing-box و…) جدا اجرا
می‌شود و نصب‌کننده آن را نصب نمی‌کند.

**چند کاربر را جواب می‌دهد؟**
طراحی برای حدود ۱۰۰ کاربر روی ۱ هسته CPU و ۱ گیگابایت RAM است.
محدودیت واقعی معمولاً پهنای باند و CPU هسته پروکسی است، نه خود پنل.

**چرا لینک اشتراک بعداً در پنل دیده نمی‌شود؟**
توکن هش‌شده ذخیره می‌شود و قابل بازیابی نیست؛ با rotate لینک جدید
بگیرید (قبلی باطل می‌شود).

**کشور سرور اشتباه تشخیص داده شده، چه کار کنم؟**
در تنظیمات، کشور را دستی اصلاح کنید؛ اصلاح دستی بر تشخیص خودکار
اولویت دارد و نام کانفیگ‌های جدید با همان ساخته می‌شود.

**TUIC و Hysteria2 چرا نیستند؟**
هر دو UDP هستند و روی شبکه‌های هدف فیلتر می‌شوند؛ Hysteria2 به
درخواست صاحب پروژه حذف شد و TUIC هم اضافه نشده است. کانفیگ‌های
WS/TLS روی 443 مطمئن‌ترین مسیرند.

**داده‌ها کجا هستند؟**
دیتابیس و بکاپ‌ها در `/var/lib/vireon`، کانفیگ در `/etc/vireon` و
باینری/فرانت‌اند در `/opt/vireon`. حذف پنل بدون `--purge-data` داده
را نگه می‌دارد.

## محدودیت‌های فعلی

صادقانه و بدون پنهان‌کاری:

- **ایجنت ترافیک هنوز تأیید زنده ندارد.** ایجنت
  ([agent/](agent/README.md)) مصرف و اتصال‌های sing-box را گزارش و قطع
  اتصال را اجرا می‌کند، ولی روی سرور واقعی هنوز E2E تأیید نشده؛ تا آن
  موقع مصرف دیتابیس را قطعیِ صورتحساب حساب نکنید.
- **نصب‌کننده هسته پروکسی نصب نمی‌کند** و روی Ubuntu تمیز با systemd
  هنوز تست نصب واقعی کامل نشده؛ تست‌های نصب‌کننده استاتیک‌اند (۸۵/۸۵).
- **تست واقعی پروتکل‌ها** روی Altare: ‏VLESS/VMess/Trojan روی WS و
  پروکسی تلگرام با کلاینت واقعی تأیید شده‌اند؛ WireGuard روی سرور
  سالم است ولی بعضی اینترنت‌ها UDP آن را می‌بندند. وضعیت دقیق:
  [docs/PROTOCOLS.md](docs/PROTOCOLS.md) و
  [docs/altare/README.md](docs/altare/README.md)
- **رمزهای دیتابیس** (اعتبارنامه‌ها، کلید خصوصی WireGuard/Reality و
  توکن تلگرام) وقتی کلید مخفی تنظیم باشد با ChaCha20-Poly1305 رمز
  می‌شوند؛ بدون کلید، پنل با هشدار به‌صورت متن ساده ذخیره می‌کند.
- **بررسی سلامت** تست TCP است؛ سلامت UDP و هندشیک پروتکل را اثبات
  نمی‌کند.
- هنوز **ریلیز رسمی** منتشر نشده؛ نصب از بیلد محلی است.

## مستندات بیشتر

- [docs/altare/README.md](docs/altare/README.md) — آموزش کامل Altare (سندباکس، Allocation، دامنه، Startup، پروتکل‌ها)
- [docs/INSTALL.md](docs/INSTALL.md) — آموزش کامل نصب و مدیریت (فارسی/English)
- [docs/PROTOCOLS.md](docs/PROTOCOLS.md) — وضعیت صادقانه و تست هر پروتکل
- [docs/SECURITY.md](docs/SECURITY.md) — امنیت و مسئولیت‌های اپراتور
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — معماری
- [PROGRESS.md](PROGRESS.md) — گزارش پیشرفت و تصمیم‌ها

## توسعه و تست

```bash
cd backend && cargo test          # تست واحد + API
cd frontend && npm run build      # تایپ‌چک + بیلد فرانت‌اند
bash tests/installer_static_test.sh
```

تست‌های واحد/API و اعتبارسنجی ساختاری کانفیگ، جای تست واقعی اتصال
کلاینت روی سرور مجاز را نمی‌گیرند و چنین ادعایی هم نمی‌شود.

---

## English

**AZARAKHSH** is an independent, from-scratch VPN/Proxy management panel:
**Rust + Axum + Tokio + SQLx + SQLite (WAL)** backend and a
**React + TypeScript + Tailwind** Premium Dark frontend, Persian RTL by
default with an English LTR switch. Every button and number is wired to
a real backend — no fake stats.

### Features

- Real dashboard (users, traffic, CPU/RAM/Disk from `/proc`, 14-day
  chart, events, alerts)
- Full user management (CRUD, enable/disable, extend, add volume, reset
  usage, expiry/volume caps, search/filter/pagination, bulk ops,
  per-user detail with configs and activity)
- Per-user subscription link (hashed unguessable token, rotate/revoke,
  standard base64 + `Subscription-Userinfo`) that is also a dedicated
  **subscription page** in the browser: status, volume
  used/remaining with progress bar, start/expiry/days left, server list
  with country flag, and per-config copy buttons + QR codes
- Inbounds like professional panels (VLESS/VMess/Trojan/Shadowsocks,
  transports tcp/ws/grpc/httpupgrade/xhttp, security
  none/tls/reality; SNI/Host default but editable) plus WireGuard
  and MTProto, plus gated Hysteria2 (default off/unverified; no
  subscription link until a real phone test).
- Automatic GeoIP country detection from the server public IP (cached,
  manual override wins, Unknown instead of guessing) and
  `<flag> <Country> | <PROTOCOL>` config naming
- Health check: concurrent independent TCP-connect probes (3s timeout)
  with latency, last-checked time and error reason per protocol
- Backup/restore with SHA-256 manifest, validation and atomic restore
- Operators/RBAC (owner/admin/operator/viewer with quotas and backend
  isolation), core telemetry agent, Telegram notifications; Argon2id
  passwords, server-side sessions,
  CSRF protection, login rate limiting, parameterized SQL, audit log
- Lightweight: ~14MB single binary, ~328KB static frontend, designed
  for 1 CPU / 1GB RAM / ~100 users

### Install (Ubuntu 22.04 / 24.04)

```bash
git clone https://github.com/arshia8058/Azarakhsh.git
cd Vireon && git checkout clean
cd backend && cargo build --release && cd ..
cd frontend && npm install && npm run build && cd ..
sudo bash installer/install.sh
```

The installer creates the `vireon` system user, `/opt/vireon`,
`/etc/vireon`, `/var/lib/vireon`, a hardened systemd unit, runs
migrations and initial-admin creation, health-checks `GET /healthz`,
and prints the initial login once. Manage it with `vireonctl`
(`status`, `logs`, `backup`, `restore`, `update`, `repair`,
`uninstall [--purge-data]`). Full guide: [docs/INSTALL.md](docs/INSTALL.md).

### Honest limitations

- The installer installs **only the panel** — no proxy/VPN core.
  Operators run sing-box/mtg themselves; the panel generates configs.
- Core traffic agent (`agent/`) is built but not yet live-verified on a
  real server; DB secrets are encrypted at rest when a secret key is
  configured.
- On Altare (proot sandbox, random allocation ports only, no TUN):
  VLESS/VMess/Trojan over WS/HTTPS, MTProto via SNI routing and
  Shadowsocks work; WireGuard is server-healthy but some ISPs block
  high-port UDP. Full guide:
  [docs/altare/README.md](docs/altare/README.md).
- Health checks are TCP-connect probes; they do not prove UDP or
  protocol handshakes.
- No official release yet; install from a local build. Real per-protocol
  E2E status: [docs/PROTOCOLS.md](docs/PROTOCOLS.md). Security notes:
  [docs/SECURITY.md](docs/SECURITY.md).
