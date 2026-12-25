# AZARAKHSH — گزارش پیشرفت

## 2026-12-19 23:59 (Asia/Tehran) — شروع
- مرحله: ۱ معماری
- انجام شد: ساختار پروژه، git branch `dev`، سند معماری `docs/ARCHITECTURE.md`، نصب Rust stable.
- تست: —
- بعدی: بک‌اند Rust (auth + کاربران + ساب‌لینک + آداپتر پروتکل‌ها)، فرانت‌اند React فارسی RTL، نصب‌کننده Ubuntu — موازی.
- مانع: تست واقعی پروتکل‌ها روی این VM ممنوع است؛ فقط تست واحد/API و اعتبارسنجی کانفیگ. تست واقعی نیازمند سرور آزمایشی با تأیید مالک.

## 2026-12-20 00:00 (Asia/Tehran) — GitHub
- ریموت origin اضافه شد: https://github.com/arshia8058/Vireon.git
- پوش dev ناموفق: `fatal: could not read Username for 'https://github.com'` — روی VM احراز هویت GitHub در دسترس نیست (gh وارد نشده، SSH هم مسدود). کامیت‌ها محلی نگه داشته می‌شوند تا مسیر پوش فراهم شود.

## 2026-12-20 00:01 (Asia/Tehran) — مرحله ۹ نصب‌کننده (زودتر، موازی)
- انجام شد: installer/install.sh، scripts/vireonctl.sh (update/repair/backup/restore/uninstall با تأیید صریح)، یونیت systemd سخت‌گیرانه، اسناد INSTALL/SECURITY/PROTOCOLS.
- تست: تست استاتیک نصب‌کننده ۸۵/۸۵ موفق؛ نصب‌کننده اجرا نشد (ممنوع روی VM).
- بعدی: بک‌اند و فرانت‌اند در حال ساخت؛ قرارداد CLI باینری (serve/migrate/create-admin/backup/restore/healthz) باید در بک‌اند پیاده شود.

## 2026-12-20 00:02 (Asia/Tehran) — مرحله ۲ رابط کاربری
- انجام شد: فرانت‌اند React+TypeScript+Tailwind، Premium Dark سبز نئونی، فارسی RTL پیش‌فرض + انگلیسی LTR، صفحات ورود/داشبورد/کاربران/جزئیات کاربر/پروتکل‌ها/اشتراک‌ها/سرور/بکاپ/تنظیمات/رویدادها، همه متصل به API، بدون داده ساختگی.
- تست: npm run build و typecheck موفق؛ باندل JS حدود ۳۰۹KB (gzip ۹۷KB).
- بعدی: بک‌اند در حال ساخت؛ قرارداد API فرانت‌اند در frontend/API_ASSUMPTIONS.md ثبت شده و با بک‌اند تطبیق داده می‌شود.

## 2026-12-20 00:06 (Asia/Tehran) — مراحل ۳ تا ۸ بک‌اند
- انجام شد: بک‌اند Rust/Axum/SQLx/SQLite WAL: ورود امن argon2 + سشن + CSRF + محدودیت نرخ، مدیریت کامل کاربران، ساب‌لینک اختصاصی با ابطال/تمدید و هدر مصرف، آداپتر هر ۷ پروتکل (تولید و اعتبارسنجی کانفیگ)، آمار واقعی سرور از /proc، بکاپ/بازیابی اعتبارسنجی‌شده، اعلان تلگرام، داشبورد واقعی، لاگ حسابرسی.
- تست: cargo test — ۱۵/۱۵ موفق (۱۰ واحدی + ۵ API بدون باز کردن سوکت).
- بعدی: یکپارچه‌سازی قرارداد فرانت‌اند/نصب‌کننده با بک‌اند (CLI، healthz، مسیرهای جایگزین)، سپس تست نهایی و گزارش.
- مانع/صداقت: تست واقعی پروتکل‌ها انجام نشده و روی این VM ممنوع است؛ نیازمند سرور آزمایشی با تأیید مالک. شمارش ترافیک از هسته (sing-box stats) هنوز وصل نیست.

## 2026-12-20 00:22 (Asia/Tehran) — مرحله ۱۰ یکپارچه‌سازی و تست نهایی
- انجام شد: قرارداد CLI نصب‌کننده در باینری (serve/migrate/create-admin/backup/restore/--version + ‎/healthz‎ + فایل کانفیگ TOML)، تطبیق مسیرهای فرانت‌اند (backups/subscriptions/server/logs)، تنظیمات ماندگار پروتکل‌ها، شکل داشبورد کامل با نمودار ۱۴ روزه و هشدار واقعی.
- تست نهایی: cargo test — ۳۵ تست موفق (۲۳ واحدی + ۱۲ API)، ۰ ناموفق. فرانت‌اند build موفق (dist ‏۳۲۸KB). تست استاتیک نصب‌کننده ۸۵/۸۵. بیلد release موفق، باینری ۱۴MB، `vireon 0.1.0`.
- وضعیت پروتکل‌ها: هر ۷ پروتکل (VLESS/VMess/Trojan/Shadowsocks/Hysteria2/WireGuard/MTProto) تولید لینک و کانفیگ سرور + اعتبارسنجی ساختاری دارند؛ تست واقعی اتصال انجام نشده (روی VM ممنوع) و نیازمند سرور آزمایشی با تأیید مالک است.
- ناقص‌های صادقانه: شمارش ترافیک از هسته sing-box هنوز وصل نیست (مصرف در DB ثبت/گزارش می‌شود ولی جمع‌آوری خودکار از هسته ندارد)؛ توکن تلگرام در DB بدون رمزنگاری ذخیره می‌شود (در API ماسک است)؛ پوش GitHub به‌خاطر نبود احراز هویت روی VM انجام نشد، کامیت‌ها محلی روی branch dev هستند.
- بعدی: تست روی سرور آزمایشی مجاز (نصب با install.sh، تست واقعی هر پروتکل، اتصال شمارش ترافیک)، بعد تصمیم انتشار.

## 2026-12-20 — مأموریت اصلاح اساسی (صفحه اشتراک، GeoIP، پایداری پروتکل‌ها)
- علت‌های ریشه‌ای: لینک Hysteria2 با `insecure=0` و `sni=<IP>` در برابر گواهی self-signed هسته رد می‌شد و هیچ پکتی به سرور نمی‌رسید؛ زیرشبکه WireGuard ناسازگار بود (fallbackهای 10.66.66.x)؛ ساب‌لینک فقط base64 بود و صفحه اختصاصی کاربر نداشت؛ کشور سرور و پرچم در نام کانفیگ‌ها نبود؛ سیستم سلامت/پینگ واقعی وجود نداشت.
- انجام شد: تنظیمات `sni`/`insecure` برای Hysteria2 (پیش‌فرض insecure=1 در حالت self-signed)، یکسان‌سازی زیرشبکه WG روی 10.66.0.0/16، صفحه اشتراک Premium Dark راست‌چین با مذاکره محتوا (مرورگر=صفحه، کلاینت=base64)، تشخیص کشور از IP عمومی با کش و اصلاح دستی (Unknown بدون حدس از hostname)، نام یکسان کانفیگ‌ها «پرچم کشور | پروتکل»، `GET /api/server/health-check` با تست TCP هم‌زمان و تایم‌اوت ۳ ثانیه، نمایش لینک اشتراک قابل‌کپی و سلامت و کشور در فرانت‌اند.
- تست: cargo test — ۲۹ واحدی + ۱۵ API موفق؛ فرانت‌اند build موفق؛ تست استاتیک نصب‌کننده و بیلد release در گزارش نهایی.
- صادقانه: تست واقعی Hysteria2/WireGuard/MTProto بعد از دیپلوی مجدد روی Altare و تست کلاینت آرشیا مشخص می‌شود؛ شمارش ترافیک از هسته هنوز وصل نیست.

## 2026-12-20 — Stage 1 (RBAC/operators) + Stage 2 (user lifecycle)
- Migration `0003_rbac_lifecycle.sql` (additive): admins gain role
  (owner/admin/operator/viewer, existing admins become owner), enabled,
  quota_volume_bytes/quota_users (0 = unlimited), credit_expires_at,
  created_by; users gain owner_admin_id, start_at, device_limit (0 =
  unlimited), expiry_message; new user_events change log (username/actor
  snapshots survive deletion).
- Backend isolation: central role gate in auth middleware + per-user
  ownership scoping in users/subscriptions handlers. Operator sees only
  own users/subscriptions/links/dashboard counts; viewer read-only with
  no credentials/settings/backup/audit/operators; admin full except
  operator management; owner full. Operator CRUD+report API is
  owner-only (`/api/operators`), delete refused while owning users,
  disable/reset-password kill sessions.
- Quota: allocated = live sum of volume_limit_bytes of the account's
  users (delete refunds automatically); unlimited user refused under a
  finite quota; enforced on create/update-volume/add-volume/bulk;
  user-count quota on create; credit expiry blocks
  create/extend/add-volume (and expiry-extending updates).
- Lifecycle: status `not_started` (disabled > not_started > expired >
  volume_exceeded > active), per-user events for
  create/update/enable/disable/extend/add-volume/reset/delete/bulk and
  subscription rotate/revoke, role-scoped CSV export
  (`GET /api/users/export.csv`), owner/admin maintenance endpoint
  (`POST /api/users/maintenance`) disabling expired/volume-exceeded
  with events. Not-started/expired subscriptions serve no configs;
  expiry_message shown on the subscription page.
- Frontend: Operators page (owner-only nav), role shown in sidebar,
  nav filtered by role, viewer read-only UI, user form/detail fields
  for start/device-limit/expiry-message, events in user detail, CSV
  download + maintenance buttons. No new dependencies.
- Tests: cargo test 39 unit + 18 API pass (new: cross-operator denial
  list/detail/update/delete/links/subscription/bulk, viewer write
  denial, quota math + credit expiry, lifecycle/status/CSV/events/
  maintenance); `npm run build` OK. Not deployed, not pushed.
- Honest gaps: device_limit is stored/reported only — enforcement
  needs core connection telemetry (Stage 3); traffic accounting from
  the core is still not wired, so volume_exceeded/maintenance act on
  stored usage only; quota/credit also apply to a non-owner admin
  account if the owner sets them (defaults unlimited).

## 2026-12-20 — Stage 3 (core telemetry) + Stage 4 (dashboard/monitoring)
- Migration `0004_telemetry_monitoring.sql` (additive): users gain
  last_seen_at/last_ip/last_protocol; new connections (external_id
  unique, username snapshot, ip/protocol/app/device, started/last_seen/
  ended, bytes, disconnect_requested_at, status), telemetry_events
  (disconnect acks), resource_samples.
- Telemetry ingest for a core agent (`docs/TELEMETRY.md` contract +
  sing-box/xray capability matrix): token rotated by owner/admin,
  shown once, stored hashed, `x-vireon-ingest-token` header with
  constant-time hash compare. Snapshot deltas (never totals) update
  connection rows, user totals, traffic_daily, last_*; unknown
  usernames rejected+counted, never created. Response disconnect list
  covers admin-requested/disabled/not-started/expired/volume-exceeded
  and device-limit excess (newest devices; device id else source IP);
  `POST /api/telemetry/ack` marks disconnects ended. Disconnect is a
  request the agent applies+acks — UI says so, no fake instant kill.
- Panel: `GET /api/connections` + `GET /api/users/{id}/connections`
  (operator own only, viewer denied), `POST
  /api/connections/{id}/disconnect`, online (≤120s)/active-connection/
  distinct-device counts in user list/detail (viewer IP masked) and
  scoped dashboard online counts. Frontend Connections page (role
  nav) with token rotation, user-detail last connection + history +
  disconnect.
- Monitoring: cgroup v2 CPU/memory when a real limit exists else
  /proc (source labelled), resource samples on dashboard/server
  requests throttled ≥30s with 30-day retention,
  `GET /api/server/resources/history?hours=`, live network rate from
  /proc/net/dev delta vs previous sample (null until computable),
  TLS expiry from optional `tls_cert_path` via openssl CLI (unknown
  stays unknown, alert <14d), log `q`+`level` filter, dashboard
  alerts for disk/RAM ≥90%, TLS, and core-down only from a real
  persisted health-check probe. Frontend: live rate + resource
  mini-chart + TLS card on dashboard/server, log search box.
- Tests: cargo test 46 unit + 21 API pass (new: ingest auth, mock
  snapshot usage/daily/last_*, device-limit + expired disconnect
  list, ack, RBAC scoping, disconnect request flow, resource
  sample/history+throttle, log filter, TLS unknown); `npm run build`
  OK. Mock telemetry in tests only — no core/proxy run on this VM.
  Not deployed, not pushed.
- Honest gaps: no real core agent yet (contract only; sing-box/xray
  sidecar still to build/test on a real server), delta dedup is the
  agent's responsibility, device identity falls back to source IP,
  resource history only covers periods when the panel is polled,
  xray has no stock per-connection kill (ack only when truly closed).

## 2026-12-20 — Stage 5 (subscription page completion)
- Verified existing page/info already had: user, total/used/remaining,
  days left, start/expiry, status + expiry_message, server country/flag,
  per-config copy + QR, copy-all + copy sub link, WG .conf download,
  content negotiation, non-active states serving no configs.
- Completed gaps: app guides (Android v2rayNG/Hiddify, iOS
  Streisand/Shadowrocket, Windows v2rayN/Hiddify) with import steps,
  subscription-link QR, initial-volume label, upload/download tiles,
  default Persian status message when expiry_message is empty,
  small-screen CSS. Public info gains initial_bytes + flat
  server_country/code/flag.
- Tests: API stage5 (active guides/QR/info; expired/not-started/
  volume/disabled serve no configs, raw 403, message shown).

## 2026-12-20 — Stage 6 (backup/settings/notifications)
- Scheduled backup settings (enabled, interval hours 1-720, retention
  count 1-100) + maintenance job (`maintenance.rs`): hourly in-process
  loop in `serve` (first pass after 60s) and callable
  `POST /api/settings/maintenance` (owner/admin, force_backup option).
  Retention pruning removes older scheduled backups only, never the
  last one; manual/CLI backups are never pruned by the scheduler.
- Backup encryption is REAL: `VIREON_BACKUP_PASSPHRASE` set =>
  Argon2id KDF + ChaCha20-Poly1305 AEAD (`chacha20poly1305` crate,
  fetched and built successfully) for panel/scheduled/CLI backups;
  restore/validate require the same passphrase, wrong/missing is a
  clear error. Without the passphrase, sha256 integrity manifest only.
- Settings: timezone, language (existing), panel_https,
  data_retention_days + `POST /api/settings/cleanup` (audit/user/
  telemetry events, resource samples, ended connections, login
  attempts, traffic_daily, expired sessions, stale dedupe markers).
- Notification preferences per event (expiry/volume/core/disk/ram/
  backup/operator/user_created/login_failed) respected by telegram
  notify hooks; expiry (<3d) / volume (>90%) scan in maintenance with
  settings dedupe markers (re-armed when expiry/volume basis changes);
  disk/RAM >=90% and core-offline (persisted health check) alerts
  deduped daily. Operator create/disable/delete/reset-password and
  lockout now notify.
- UI: Settings (timezone, HTTPS toggle, retention, update URL +
  check, maintenance/cleanup buttons, notification toggles, sessions)
  and Backup page (schedule form, last run, encryption state,
  kind/encrypted badges).
- Tests: API stage6 (settings validation, scheduled backup +
  retention=2, warning scan + dedupe, cleanup, operator denial);
  unit backup_due/warning classification; encrypted backup roundtrip.

## 2026-12-20 — Stage 7 (security)
- Migration `0005_security_maintenance.sql` (additive): login_attempts
  table, sessions ip/user_agent/last_seen_at, backups kind/encrypted.
- Persistent lockout: 5 failures/5min per username+IP (X-Forwarded-For
  first hop; per-username when no proxy header), survives restart,
  failed/locked logins audit-logged, success clears the window.
- Admin sessions: `GET /api/auth/sessions` (owner all, admin own),
  `DELETE /api/auth/sessions/{id}` revoke one,
  `POST /api/auth/force-logout` (owner/admin self, owner others).
- Secure cookie when X-Forwarded-Proto=https or panel_https setting.
- Security headers middleware (nosniff, frame DENY, referrer, CSP
  same-origin + inline for sub page, permissions-policy) and general
  API rate limit per session/IP in-memory (default 600/min,
  VIREON_API_RATE_LIMIT_PER_MIN; login/telemetry exempt).
- Telegram token encryption at rest: `VIREON_SECRET_KEY` set =>
  ChaCha20-Poly1305 `enc:v1:` storage, plaintext migrated in place on
  startup, masked in API; without the key plaintext-in-DB as before
  (documented in docs/SECURITY.md with file-permission guidance).
  No fake crypto anywhere.
- Tests: API stage7 (headers, Secure cookie, sessions list/revoke/
  force-logout + admin scope, persistent per-IP lockout, rate limit);
  unit secret AEAD roundtrip/wrong-key.

## 2026-12-20 — Stage 8 (installer/updater/docs)
- Upgrade backs up DB before migration at three layers: vireonctl
  update (existing, now labelled pre-migration), installer re-run
  (pre-upgrade bundle, abort on failure), and the binary itself
  (`<db>.pre-upgrade-v<N>-<ts>.bak` VACUUM INTO snapshot when
  migrations are pending; snapshot failure aborts migration).
- `GET /api/version` update check: local version always; latest only
  from operator-configured https `update_url`, never guessed.
- Docs: new `docs/UPGRADE.md` (upgrade/rollback, update check,
  low-resource tuning, env vars), new `docs/E2E_CHECKLIST.md`
  (real-server protocol/telemetry/backup/operator checklist),
  INSTALL/SECURITY updated. SQLite pragmas: WAL + synchronous NORMAL
  + ~2MB cache/conn + temp_store MEMORY + mmap off; pool size env
  `VIREON_DB_POOL_SIZE` (1-20, default 5).
- Tests: API stage8 pre-migration snapshot; installer static test
  extended to 95 assertions.

## Stages 1-8 honest status (2026-12-20)
- Done in code + tests: RBAC/operators/quota, lifecycle, telemetry
  ingest contract + connections, monitoring, subscription page,
  scheduled/encrypted backup + maintenance + notifications, security
  (lockout/sessions/headers/rate-limit/secret encryption), installer/
  upgrade/docs. cargo test 56 unit + 26 API pass; npm build OK;
  installer static 95/95. Committed locally on dev; NOT pushed, NOT
  deployed.
- Not implemented / incomplete, honestly: no real core agent yet
  (telemetry contract only); traffic accounting depends on that
  agent; device_limit enforcement depends on agent disconnect acks;
  WireGuard server private key + user credentials remain plaintext in
  the DB (only telegram token is AEAD-encrypted, and only with
  VIREON_SECRET_KEY set); backup encryption only with passphrase set;
  update check needs operator update_url (no official release feed);
  resource history only covers polled periods + hourly maintenance;
  timezone setting is stored/displayed, timestamps remain epoch/UTC
  internally; Hysteria2 re-added gated (default off/unverified, owner decision 2026-12-25); OpenVPN remains removed by owner decision.
- Real protocol E2E, real install/upgrade, and phone tests still
  require an owner-approved server (docs/E2E_CHECKLIST.md); nothing
  here was run against a live core, and no proxy/VPN ran on this VM.
