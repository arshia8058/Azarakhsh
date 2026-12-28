# معماری ورودی آذرخش (Azarakhsh Entry Architecture)

## دو حالت

### حالت بدون دامنه (IP Mode)
فقط یک IP عمومی و یک پورت ورودی اصلی لازم است؛ دامنه، DNS و Cloudflare لازم نیست.
اینباندهای حالت IP (`mode="ip"`) خودتوصیف‌اند: IP و پورت ورودی داخل خود ردیف ذخیره می‌شود،
پس تغییر حالت هیچ کانفیگ قبلی را بازنویسی نمی‌کند. ساخت: تنظیمات ← حالت ورودی ← IP،
بعد در اینباندها حالت «IP» را انتخاب کنید. شنونده ورودی:
`installer/nginx-entry-ip.conf.example` (HTTP ساده، مسیریابی با مسیر خنثی).

هشدار صادقانه رمزنگاری: ورودی IP بدون TLS است. VMess و Shadowsocks ذاتاً AEAD رمزنگاری‌شده‌اند؛
VLESS/Trojan روی ws/none رمزنگاری ندارند و برای شبکه‌های حساس توصیه نمی‌شوند.
TLS خودامضا عمداً انتخاب نشد: کلاینت‌ها SNI=IP و گواهی خودامضا را ناسازگار رد می‌کنند.

### حالت با دامنه (Domain Mode)
دامنه اختصاصی + TLS (و Cloudflare اختیاری) مثل قبل؛ `VIREON_FRONT_DOMAIN`/`VIREON_FRONT_PORT`.
اگر `VIREON_FRONT_DOMAIN` خالی باشد، تنظیم `entry_domain` پنل همان
دامنه front مؤثر است (لینک‌ها، مسیرهای nginx و host/SNI اینباندها)؛
env وقتی هر دو باشند برنده است. نصب‌کننده دامنه پنل/front/هاست
مستقیم را جدا می‌گیرد (`--panel-domain`/`--front-domain`/
`--direct-host`؛ `--domain` هر دو را با هم می‌گذارد) و بلوک front
جدا روی `127.0.0.1:18081` می‌سازد (فقط مسیرها + 404، بدون پنل).
حالت IP و front محیطی (env) هم‌زمان فعال نمی‌شوند.

## کدام پروتکل واقعاً پورت مشترک دارد؟

| پروتکل/ترنسپورت | اشتراک پورت ورودی | توضیح |
|---|---|---|
| VLESS/VMess/Trojan: ws, xhttp, httpupgrade, grpc | ✅ بله | مسیریابی HTTP با مسیر؛ xhttp مرکزی‌ترین گزینه است ولی بقیه هم همان شنونده را شریک‌اند |
| Shadowsocks ws (v2ray-plugin) | ✅ بله | پل روی همان پورت؛ اینباند مستقیم SS فقط upstream لوپ‌بک است |
| MTProto (FakeTLS) | ✅ با تفکیک SNI | stream `ssl_preread`: SNI پروکسی → mtg، بقیه → ورودی HTTP/TLS |
| WireGuard | ✅ همان شماره، UDP | TCP و UDP فضای جدا دارند |
| AmneziaWG | ❌ پورت UDP جدا | با WireGuard روی یک سوکت UDP قابل تفکیک نیست |
| Shadowsocks tcp، VLESS/VMess/Trojan tcp، Reality | ❌ پورت جدا | خام‌اند؛ مسیر/SNI برای مسیریابی ندارند |
| Sudoku | ❌ پورت جدا | سرویس مستقل خودش |
| Hysteria2 | ❌ پورت UDP جدا | قفل‌دار (gated): پیش‌فرض خاموش/تأییدنشده، تا تست واقعی گوشی لینک نمی‌آید |
| TUIC | — | در پروژه نیست |

XHTTP به‌تنهایی «همه‌چیز روی یک پورت» نمی‌کند؛ اشتراک واقعی از مسیریابی HTTP
(مسیر برای ws/xhttp/httpupgrade و serviceName برای grpc) می‌آید، نه از XHTTP.
پروتکل‌های ناسازگار مصنوعی روی یک پورت گذاشته نشده‌اند.

## Port Manager
`GET /api/inbounds/ports` حالا `port_manager` هم برمی‌گرداند: پورت‌های محافظت‌شده
(SSH=22 و پورت پنل؛ پورت ورودی نمی‌تواند آن‌ها را بگیرد)، اینباندهای شریک پورت ورودی،
اینباندهای پورت‌جدا، تداخل‌ها و جدول اشتراک بالا. نصب‌کننده هنگام نصب تداخل پورت
ورودی با شنونده موجود را هشدار می‌دهد و فایروال را فقط برای پورت‌های فعال باز می‌کند.

## سرور ضعیف (۱ CPU / ۱GB / ۲۰GB / ~۱۰۰ کاربر)
- پنل یک باینری Rust سبک است؛ pool دیتابیس محدود، SQLite WAL با cache کوچک و mmap خاموش.
- نمایش منابع کانتینرآگاه است (cgroup v2: cpu.stat/cpu.max/memory.current/memory.max)؛
  اگر محدودیت کانتینر نباشد، عدد صادقانه /proc نمایش داده می‌شود و منبع مشخص است.
- لاگ‌ها چرخش/نگهداری دارند (data_retention_days) و پردازش تکراری با قفل‌های sync جلوگیری می‌شود.

## تغییر نام مخزن GitHub
نام جدید: `Azarakhsh`. تغییر نام ریپو از داخل Settings خود GitHub انجام می‌شود
(مخزن جدید ساخته نمی‌شود و تاریخچه حفظ می‌شود):
Settings → General → Repository name → `Azarakhsh` → Rename.
بعد روی هر کلون: `git remote set-url origin https://github.com/arshia8058/Azarakhsh.git`
آپدیتر پنل پیش‌فرض `arshia8058/Azarakhsh` است و تا انجام rename به `arshia8058/Vireon` برمی‌گردد.
