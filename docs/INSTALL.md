# نصب AZARAKHSH — Install Guide

> وضعیت صادقانه: نصب‌کننده و ابزار مدیریت آماده و به‌صورت استاتیک تست شده‌اند
> (`bash -n` + تست‌های grep در `tests/installer_static_test.sh`). نصب واقعی روی
> سرور هنوز انجام نشده و تست واقعی پروتکل‌ها نیازمند سرور آزمایشی با تأیید
> مالک است (نگاه کنید به `docs/PROTOCOLS.md`). نصب‌کننده فقط خودِ پنل را نصب
> می‌کند و هیچ هسته پروکسی/VPN نصب نمی‌کند.
>
> Honest status: the installer and management CLI are written and statically
> tested (`bash -n` + grep assertions in `tests/installer_static_test.sh`).
> A real server install has not been performed yet, and real protocol E2E
> testing requires an owner-approved test server (see `docs/PROTOCOLS.md`).
> The installer installs only the panel — no proxy/VPN core.

---

## فارسی

### پیش‌نیازها

- Ubuntu 22.04 یا 24.04 (معماری x86_64 یا arm64)
- حداقل 512 مگابایت RAM (پیشنهاد: 1 گیگابایت برای حدود 100 کاربر)، 1 هسته CPU
- حداقل 1 گیگابایت فضای خالی روی دیسک
- دسترسی root (sudo) و systemd

### نصب از روی بیلد محلی

اول بک‌اند و فرانت‌اند را بیلد کنید (باینری Rust و خروجی Vite)، بعد:

```bash
sudo bash installer/install.sh
```

نصب‌کننده به‌صورت خودکار این مسیرها را پیدا می‌کند:
`backend/target/release/vireon` و `frontend/dist`. اگر جای دیگری هستند:

```bash
sudo VIREON_BINARY_PATH=/path/to/vireon \
     VIREON_FRONTEND_DIR=/path/to/dist \
     bash installer/install.sh
```

اگر باینری فایل‌های فرانت‌اند را داخل خودش دارد: `VIREON_FRONTEND_DIR=none`.

### نصب از روی ریلیز (فعلاً جای‌نگهدار / placeholder)

هنوز ریلیز رسمی وجود ندارد و هیچ آدرس پیش‌فرضی در نصب‌کننده نیست. وقتی ریلیز
منتشر شد، تاربال باید شامل فایل `vireon` و اختیاری پوشه `frontend/` باشد:

```bash
sudo VIREON_RELEASE_URL=https://example.invalid/vireon.tar.gz \
     VIREON_RELEASE_SHA256=<sha256-hex> \
     bash installer/install.sh
```

چک‌سام SHA-256 الزامی است؛ نصب بدون بررسی فقط با
`VIREON_ALLOW_UNVERIFIED_RELEASE=1` ممکن است (پیشنهاد نمی‌شود).

### تنظیمات نصب (متغیرهای محیطی)

| متغیر | پیش‌فرض | توضیح |
|---|---|---|
| `VIREON_PANEL_PORT` | `8080` | پورت TCP پنل |
| `VIREON_PANEL_BIND` | `0.0.0.0` | آدرس bind پنل |
| `VIREON_DOMAIN` | — | دامنه عمومی، فقط برای چاپ آدرس ورود |
| `VIREON_ADMIN_USERNAME` | `admin` | نام کاربری مدیر اولیه |
| `VIREON_ADMIN_PASSWORD` | تصادفی | رمز مدیر اولیه؛ اگر خالی باشد ساخته و یک‌بار چاپ می‌شود |
| `VIREON_ENABLED_PORTS` | — | پورت‌های اضافه فایروال، مثل `"443/tcp 8443/udp"` |
| `VIREON_BINARY_PATH` | جستجوی خودکار | مسیر باینری آماده |
| `VIREON_FRONTEND_DIR` | جستجوی خودکار | مسیر خروجی فرانت‌اند یا `none` |
| `VIREON_RELEASE_URL` / `VIREON_RELEASE_SHA256` | — | نصب از ریلیز (placeholder) |

### نصب‌کننده چه کار می‌کند؟

1. سیستم‌عامل (Ubuntu 22.04/24.04)، معماری و منابع (RAM/CPU/دیسک) را بررسی می‌کند.
2. وابستگی‌های پایه را نصب می‌کند: `ca-certificates curl tar gzip openssl sqlite3 iproute2` — هیچ هسته پروکسی/VPN نصب نمی‌شود.
3. کاربر سیستمی `vireon` (بدون لاگین) و پوشه‌های `/opt/vireon`، `/etc/vireon`، `/var/lib/vireon` را می‌سازد.
4. باینری و فایل‌های فرانت‌اند را نصب می‌کند (نسخه قبلی باینری با پسوند `.prev` نگه داشته می‌شود).
5. کانفیگ `/etc/vireon/config.toml` و کلید مخفی را فقط اگر وجود نداشته باشند می‌سازد؛ اجرای دوباره نصب‌کننده هیچ‌وقت کانفیگ، دیتابیس یا رمز مدیر را بازنویسی نمی‌کند (idempotent).
6. یونیت systemd سخت‌گیرانه `vireon.service` را نصب می‌کند (کاربر غیرروت، `NoNewPrivileges`، `ProtectSystem=strict`، `PrivateTmp`، محدودیت حافظه/CPU).
7. مهاجرت دیتابیس را با `vireon migrate` و ساخت مدیر اولیه را با `vireon create-admin` انجام می‌دهد.
8. فقط اگر ufw از قبل فعال باشد، پورت پنل و پورت‌های `VIREON_ENABLED_PORTS` را باز می‌کند؛ ufw را خودش فعال نمی‌کند.
9. سرویس را روشن می‌کند، سلامت پنل را با `GET /healthz` بررسی می‌کند و اطلاعات ورود اولیه را چاپ می‌کند.

### اولین ورود

در پایان نصب، آدرس پنل و نام کاربری/رمز مدیر چاپ می‌شود. رمز تصادفی فقط
همان یک‌بار نشان داده می‌شود؛ ذخیره‌اش کنید و بعد از اولین ورود عوضش کنید.
پنل به‌صورت HTTP روی پورت انتخابی بالا می‌آید؛ قبل از در دسترس قراردادن در
اینترنت، حتماً پشت HTTPS (ریورس‌پروکسی مثل Nginx/Caddy) قرارش دهید —
`docs/SECURITY.md` را ببینید.

### مدیریت با vireonctl

```bash
sudo vireonctl status          # وضعیت سرویس، نسخه و سلامت
sudo vireonctl logs -n 100     # لاگ‌ها (-f برای دنبال‌کردن زنده)
sudo vireonctl backup          # بکاپ در /var/lib/vireon/backups
sudo vireonctl restore <file>  # بازیابی (تایپ RESTORE لازم است؛ قبلش بکاپ ایمنی گرفته می‌شود)
sudo vireonctl update          # به‌روزرسانی از VIREON_BINARY_PATH یا VIREON_RELEASE_URL
sudo vireonctl repair          # اصلاح کاربر/پوشه/دسترسی/یونیت و ری‌استارت
sudo vireonctl uninstall       # حذف پنل، نگه‌داشتن داده و بکاپ‌ها (تایپ UNINSTALL)
sudo vireonctl uninstall --purge-data   # حذف کامل داده‌ها (تأیید دوم: تایپ PURGE)
```

به‌روزرسانی اول بکاپ می‌گیرد و اگر نسخه جدید سالم بالا نیاید، خودکار به
باینری قبلی برمی‌گردد.

### قرارداد CLI باینری بک‌اند (فرض مستند)

نصب‌کننده و vireonctl دقیقاً این زیرفرمان‌ها را از باینری `vireon` انتظار دارند:

| فرمان | رفتار مورد انتظار |
|---|---|
| `vireon serve --config /etc/vireon/config.toml` | اجرای پنل (پورت/مسیرها از کانفیگ) |
| `vireon migrate --config ...` | اجرای مهاجرت‌های دیتابیس؛ idempotent؛ کد خروج 0 یعنی موفقیت |
| `vireon create-admin --config ... --username NAME` | رمز از متغیر محیطی `VIREON_ADMIN_PASSWORD` خوانده می‌شود (نه از argv)؛ چاپ `created` یا `exists`؛ هرگز رمز مدیر موجود را ریست نمی‌کند |
| `vireon backup --config ... --output FILE` | ساخت بکاپ معتبر (دیتابیس+کانفیگ، با بررسی سلامت) |
| `vireon restore --config ... --input FILE` | اعتبارسنجی بکاپ قبل از اعمال؛ اعمال اتمیک |
| `vireon --version` | چاپ نسخه |
| `GET /healthz` روی پورت پنل | پاسخ HTTP 200 وقتی پنل سالم است |

### ارتقا، بکاپ خودکار و منابع کم

ارتقا و مسیر برگشت، بررسی نسخه، تنظیم سرور کوچک و متغیرهای
`VIREON_SECRET_KEY` / `VIREON_BACKUP_PASSPHRASE` / `VIREON_DB_POOL_SIZE`
در `docs/UPGRADE.md` آمده است. چک‌لیست تست واقعی روی سرور:
`docs/E2E_CHECKLIST.md`. بکاپ خودکار و اعلان‌ها از داخل تنظیمات پنل
فعال می‌شوند و ساعتی داخل خود پنل اجرا می‌شوند (cron لازم نیست).

### رفع اشکال

- `vireonctl status` و `vireonctl logs -n 100` اولین قدم‌اند.
- اگر سرویس بالا نمی‌آید: `sudo vireonctl repair`، بعد دوباره لاگ‌ها.
- خطای پورت اشغال: پورت دیگری انتخاب کنید و دوباره نصب‌کننده را با
  `VIREON_PANEL_PORT` جدید اجرا کنید (کانفیگ موجود دست‌نخورده می‌ماند؛ اگر
  کانفیگ قبلاً ساخته شده، پورت داخل `/etc/vireon/config.toml` و
  `/etc/vireon/vireon.env` را هماهنگ ویرایش کنید).

---

## English

### Requirements

- Ubuntu 22.04 or 24.04 (x86_64 or arm64)
- At least 512 MB RAM (1 GB recommended for ~100 users), 1 CPU core
- At least 1 GB free disk, root (sudo) access, systemd

### Install from a local build

Build the backend and frontend first (Rust binary + Vite output), then:

```bash
sudo bash installer/install.sh
```

The installer auto-detects `backend/target/release/vireon` and
`frontend/dist`. To point elsewhere:

```bash
sudo VIREON_BINARY_PATH=/path/to/vireon \
     VIREON_FRONTEND_DIR=/path/to/dist \
     bash installer/install.sh
```

If the binary embeds its frontend assets: `VIREON_FRONTEND_DIR=none`.

### Install from a release (placeholder for now)

There is no official release yet and no default URL in the installer. When
releases exist, the tarball must contain a `vireon` binary and optionally a
`frontend/` directory:

```bash
sudo VIREON_RELEASE_URL=https://example.invalid/vireon.tar.gz \
     VIREON_RELEASE_SHA256=<sha256-hex> \
     bash installer/install.sh
```

The SHA-256 checksum is mandatory; skipping verification requires explicitly
setting `VIREON_ALLOW_UNVERIFIED_RELEASE=1` (not recommended).

### Installer environment variables

| Variable | Default | Meaning |
|---|---|---|
| `VIREON_PANEL_PORT` | `8080` | Panel TCP port |
| `VIREON_PANEL_BIND` | `0.0.0.0` | Panel bind address |
| `VIREON_DOMAIN` | — | Public hostname, only used to print the login URL |
| `VIREON_ADMIN_USERNAME` | `admin` | Initial admin username |
| `VIREON_ADMIN_PASSWORD` | random | Initial admin password; generated and printed once if unset |
| `VIREON_ENABLED_PORTS` | — | Extra firewall ports, e.g. `"443/tcp 8443/udp"` |
| `VIREON_BINARY_PATH` | auto-detect | Pre-built binary path |
| `VIREON_FRONTEND_DIR` | auto-detect | Frontend build output, or `none` |
| `VIREON_RELEASE_URL` / `VIREON_RELEASE_SHA256` | — | Release install (placeholder) |

### What the installer does

1. Checks OS (Ubuntu 22.04/24.04), architecture and resources (RAM/CPU/disk).
2. Installs base dependencies only: `ca-certificates curl tar gzip openssl sqlite3 iproute2` — no proxy/VPN core is installed.
3. Creates the `vireon` system user (no login shell) and `/opt/vireon`, `/etc/vireon`, `/var/lib/vireon`.
4. Installs the binary and frontend assets (previous binary kept as `.prev`).
5. Creates `/etc/vireon/config.toml` and the secret key only if absent; re-running never overwrites config, database or the admin password (idempotent).
6. Installs the hardened `vireon.service` systemd unit (unprivileged user, `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, memory/CPU limits).
7. Runs DB migration via `vireon migrate` and initial admin creation via `vireon create-admin`.
8. Opens the panel port and `VIREON_ENABLED_PORTS` in ufw only if ufw is already active; it never enables ufw itself.
9. Starts the service, health-checks `GET /healthz`, and prints the initial login info.

### First login

The panel URL and admin credentials are printed at the end of the install. A
generated password is shown exactly once — store it and change it after the
first login. The panel serves plain HTTP on the chosen port; put it behind
HTTPS (Nginx/Caddy reverse proxy) before exposing it to the internet — see
`docs/SECURITY.md`.

### Managing with vireonctl

```bash
sudo vireonctl status          # service state, version, health
sudo vireonctl logs -n 100     # logs (-f to follow)
sudo vireonctl backup          # backup into /var/lib/vireon/backups
sudo vireonctl restore <file>  # restore (type RESTORE; safety backup first)
sudo vireonctl update          # update from VIREON_BINARY_PATH / VIREON_RELEASE_URL
sudo vireonctl repair          # fix user/dirs/permissions/unit, restart
sudo vireonctl uninstall       # remove panel, keep data/backups (type UNINSTALL)
sudo vireonctl uninstall --purge-data   # also delete data (second confirmation: PURGE)
```

Update takes a backup first and automatically rolls back to the previous
binary if the new version does not become healthy.

### Backend binary CLI contract (documented assumption)

The installer and vireonctl expect exactly these subcommands from the
`vireon` binary:

| Command | Expected behaviour |
|---|---|
| `vireon serve --config /etc/vireon/config.toml` | Run the panel (port/paths from config) |
| `vireon migrate --config ...` | Run DB migrations; idempotent; exit 0 on success |
| `vireon create-admin --config ... --username NAME` | Password read from `VIREON_ADMIN_PASSWORD` env var (never argv); prints `created` or `exists`; never resets an existing admin password |
| `vireon backup --config ... --output FILE` | Create a validated backup (DB+config, integrity-checked) |
| `vireon restore --config ... --input FILE` | Validate the backup before applying; apply atomically |
| `vireon --version` | Print version |
| `GET /healthz` on the panel port | HTTP 200 when healthy |

### Upgrade, scheduled backup, low resources

Upgrade/rollback, update check, small-host tuning and the
`VIREON_SECRET_KEY` / `VIREON_BACKUP_PASSPHRASE` / `VIREON_DB_POOL_SIZE`
variables are documented in `docs/UPGRADE.md`. Real-server test
checklist: `docs/E2E_CHECKLIST.md`. Scheduled backups and notifications
are enabled in panel settings and run hourly in-process (no cron).

### Troubleshooting

- Start with `vireonctl status` and `vireonctl logs -n 100`.
- Service not coming up: `sudo vireonctl repair`, then check logs again.
- Port already in use: pick another port and re-run the installer with the
  new `VIREON_PANEL_PORT` (existing config is preserved; if config already
  exists, edit the port consistently in `/etc/vireon/config.toml` and
  `/etc/vireon/vireon.env`).
