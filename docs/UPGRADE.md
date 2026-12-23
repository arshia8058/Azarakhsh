# ارتقا و به‌روزرسانی AZARAKHSH — Upgrade Guide

## فارسی

### مسیر ارتقا (خلاصه امن)

1. **قبل از مهاجرت دیتابیس همیشه بکاپ گرفته می‌شود** — سه لایه:
   - `vireonctl update` قبل از هر کاری بکاپ کامل می‌گیرد و اگر مهاجرت یا
     بررسی سلامت نسخه جدید ناموفق باشد، خودکار به باینری قبلی برمی‌گردد.
   - اجرای دوباره `installer/install.sh` روی سرور موجود، اگر دیتابیس
     وجود داشته باشد اول بکاپ `vireon-pre-upgrade-<تاریخ>.tar.gz` در
     `/var/lib/vireon/backups` می‌سازد؛ اگر بکاپ ناموفق باشد مهاجرت
     انجام نمی‌شود.
   - خود باینری هم وقتی مهاجرت معلق وجود دارد، قبل از اعمال آن یک
     اسنپ‌شات سازگار کنار دیتابیس می‌سازد:
     `vireon.db.pre-upgrade-v<نسخه قبلی>-<زمان>.bak` (دسترسی 0600).
     اگر ساخت اسنپ‌شات ناموفق باشد، مهاجرت متوقف می‌شود.
2. مهاجرت‌ها فقط افزایشی‌اند (جدول/ستون جدید) و اجرای دوباره‌شان بی‌اثر است.
3. بعد از ارتقا: `vireonctl status` و ورود به پنل را بررسی کنید؛ یک
   بکاپ دستی جدید بگیرید و بازیابی آزمایشی را روی محیط جدا تست کنید.

### بررسی نسخه جدید

در تنظیمات پنل می‌توانید `update_url` را روی یک آدرس HTTPS بگذارید که
`{"version": "x.y.z"}` (یا متن ساده نسخه) برمی‌گرداند. دکمه «بررسی
به‌روزرسانی» نسخه فعلی را با آن مقایسه می‌کند. **بدون تنظیم این آدرس،
هیچ نسخه «آخرین» حدس زده نمی‌شود** و پنل صریحاً می‌گوید تنظیم نشده است.
خودِ به‌روزرسانی همیشه دستی و با `vireonctl update` از منبع بررسی‌شده
(چک‌سام SHA-256) انجام می‌شود؛ پنل خودش را خودکار آپدیت نمی‌کند.

### تنظیم منابع کم (سرور کوچک)

- SQLite در حالت WAL است، `synchronous=NORMAL`، کش صفحه حدود ۲ مگابایت
  برای هر اتصال، `temp_store=MEMORY` و mmap خاموش (مصرف RAM قابل پیش‌بینی).
- اندازه پول اتصال: متغیر محیطی `VIREON_DB_POOL_SIZE` (۱ تا ۲۰، پیش‌فرض ۵).
  روی سرور ۵۱۲ مگابایتی مقدار ۲ یا ۳ کافی است.
- محدودیت نرخ API: `VIREON_API_RATE_LIMIT_PER_MIN` (پیش‌فرض ۶۰۰ درخواست
  در دقیقه برای هر نشست/IP).
- یونیت systemd سقف حافظه/CPU دارد (`MemoryMax=768M`، `CPUQuota=90%`)؛
  روی هاست خیلی کوچک می‌توانید `MemoryMax` را تا حدود 256M پایین بیاورید،
  ولی اول با `vireonctl status` و داشبورد مصرف واقعی را ببینید.
- بکاپ خودکار و نگهداری داخل خود پنل و ساعتی اجرا می‌شود؛ cron جدا لازم نیست.
  نگهداری داده (`data_retention_days`) لاگ‌ها/نمونه‌ها را محدود نگه می‌دارد.

### متغیرهای محیطی مهم

| متغیر | کاربرد |
|---|---|
| `VIREON_SECRET_KEY` | کلید رمزنگاری اسرار دیتابیس (اعتبارنامه کاربران، کلید خصوصی وایرگارد، توکن تلگرام؛ ترجیحاً ۶۴ رقم هگز) — بدون آن فایل `secret_file` اینستالر (`/etc/vireon/secret.key`) استفاده می‌شود؛ گم‌کردن کلید یعنی اعتبارنامه‌ها قابل بازیابی نیستند |
| `VIREON_BACKUP_PASSPHRASE` | رمز بکاپ‌های رمزنگاری‌شده؛ برای بازیابی همان رمز لازم است |
| `VIREON_DB_POOL_SIZE` | اندازه پول SQLite |
| `VIREON_API_RATE_LIMIT_PER_MIN` | سقف نرخ API |

این‌ها را در `/etc/vireon/vireon.env` (دسترسی 0640) بگذارید و سرویس را
ری‌استارت کنید. **رمز بکاپ را جدا از خود بکاپ نگه دارید**؛ بدون آن
بکاپ رمزنگاری‌شده قابل بازیابی نیست.

---

## English

### Upgrade path

1. **The database is always backed up before migration** — three layers:
   - `vireonctl update` takes a full backup first and rolls back to the
     previous binary automatically if migration or health check fails.
   - Re-running `installer/install.sh` over an existing install creates
     `vireon-pre-upgrade-<date>.tar.gz` in `/var/lib/vireon/backups`
     before migrating; a failed backup aborts the migration.
   - The binary itself snapshots `<db>.pre-upgrade-v<old>-<ts>.bak`
     (mode 0600, `VACUUM INTO`) whenever migrations are pending, and
     aborts the migration if the snapshot fails.
2. Migrations are additive-only and idempotent.
3. After upgrading: check `vireonctl status`, log in, take a fresh
   manual backup, and test-restore it somewhere separate.

### Update check

Set `update_url` in panel settings to an HTTPS URL returning
`{"version": "x.y.z"}` (or plain text). The settings page compares it
with the running version. **With no URL configured, no "latest" version
is ever guessed.** Updating itself stays manual via `vireonctl update`
from a checksum-verified source; the panel never self-updates.

### Low-resource tuning

- SQLite WAL, `synchronous=NORMAL`, ~2 MB page cache per connection,
  `temp_store=MEMORY`, mmap off (predictable RSS).
- `VIREON_DB_POOL_SIZE` (1–20, default 5); 2–3 is enough on 512 MB hosts.
- `VIREON_API_RATE_LIMIT_PER_MIN` (default 600/min per session/IP).
- The systemd unit caps memory/CPU (`MemoryMax=768M`, `CPUQuota=90%`);
  it can be lowered toward 256M on tiny hosts after checking real usage.
- Scheduled backup/maintenance runs hourly in-process; no cron needed.
  `data_retention_days` bounds log/sample growth.

### Key environment variables

| Variable | Purpose |
|---|---|
| `VIREON_SECRET_KEY` | Encrypts DB secrets at rest — user credentials, WireGuard private keys, telegram token (prefer 64 hex chars = 32 random bytes); without it the installer's `secret_file` (`/etc/vireon/secret.key`) is used. Losing the key makes encrypted credentials unrecoverable — keep a copy separate from DB backups |
| `VIREON_BACKUP_PASSPHRASE` | Passphrase for encrypted backups; required again to restore |
| `VIREON_DB_POOL_SIZE` | SQLite pool size |
| `VIREON_API_RATE_LIMIT_PER_MIN` | API rate limit |

Put them in `/etc/vireon/vireon.env` (0640) and restart the service.
**Keep the backup passphrase separate from the backups** — without it,
encrypted backups cannot be restored.

---

## Panel self-update from GitHub (بخش «به‌روزرسانی» پنل)

Owner-only **Update** section in the panel. It checks
`github.com/<repo>` (env `VIREON_UPDATE_REPO`, default
`arshia8058/Azarakhsh` (fallback `arshia8058/Vireon` until repo rename); branch fallback `VIREON_UPDATE_BRANCH`, default
`clean`) for the latest **release**. One-click update is enabled only
when that release carries both assets below; otherwise the panel says
so honestly and shows the branch head instead. Applying an update:
download → SHA-256 verify → extract (path-traversal rejected) → new
binary `--version` sanity → backup DB + current binary + frontend
under `<backup_dir>/update-<ts>/` → atomic install → restart
(`VIREON_UPDATE_RESTART_CMD`, else `systemctl restart vireon.service`,
else re-exec) → detached watchdog health-checks `/healthz` for ~60s
and rolls back binary+frontend on failure. Optional
`VIREON_GITHUB_TOKEN` for private repos/rate limits; `VIREON_COMMIT`
shows the build commit in the UI.

### Publishing a release the updater can install

1. Bump `backend/Cargo.toml` version (tag must be `v<version>`).
2. Build release binary + frontend; package exactly:
   `azarakhsh-v<version>.tar.gz` containing `app/vireon` (binary) and
   `app/frontend/` (built assets); scripts/agent may ride along.
3. `sha256sum azarakhsh-v<version>.tar.gz > SHA256SUMS`
4. Create the GitHub release with tag `v<version>`, release notes
   (shown as changelog in the panel), and upload **both**
   `azarakhsh-v<version>.tar.gz` and `SHA256SUMS` as assets.
