import React, { createContext, useContext, useEffect, useState } from 'react';
export type Lang = 'fa' | 'en';
const fa = {
  app:'ویرئون', panel:'پنل مدیریت', dashboard:'داشبورد', users:'کاربران', protocols:'پروتکل‌ها', inbounds:'اینباندها', subscriptions:'اشتراک‌ها', server:'سرور', backup:'پشتیبان‌گیری', settings:'تنظیمات', audit:'رویدادها و ممیزی', logout:'خروج',
  login:'ورود', setup:'راه‌اندازی مدیر', setupHint:'برای شروع، حساب مدیر ساخته می‌شود.', username:'نام کاربری', password:'رمز عبور', confirmPassword:'تکرار رمز عبور', signIn:'ورود به پنل', createAdmin:'ساخت مدیر و ورود',
  totalUsers:'کل کاربران', active:'فعال', disabled:'غیرفعال', expired:'منقضی', trafficUsed:'ترافیک مصرفی', trafficRemaining:'ترافیک باقی‌مانده', traffic:'ترافیک', cpu:'پردازنده', ram:'حافظه', disk:'دیسک', services:'سرویس‌ها', recentEvents:'رویدادهای اخیر', alerts:'هشدارها', dailyTraffic:'ترافیک روزانه',
  search:'جست‌وجو…', all:'همه', createUser:'کاربر جدید', edit:'ویرایش', del:'حذف', enable:'فعال‌سازی', disable:'غیرفعال‌سازی', extend:'تمدید', addVolume:'افزودن حجم', resetUsage:'صفر کردن مصرف', bulk:'عملیات گروهی', apply:'اعمال', cancel:'لغو', save:'ذخیره', close:'بستن',
  name:'نام', status:'وضعیت', usage:'مصرف', volume:'حجم (GB)', expiry:'انقضا', days:'روز', created:'ساخته‌شده', actions:'عملیات', note:'یادداشت', protocol:'پروتکل‌ها', prev:'قبلی', next:'بعدی', page:'صفحه', of:'از', selected:'انتخاب‌شده',
  loading:'در حال بارگذاری…', error:'خطا رخ داد', retry:'تلاش دوباره', empty:'داده‌ای وجود ندارد.', copy:'کپی', copied:'کپی شد', qr:'کد QR', config:'کانفیگ', subscription:'اشتراک', activity:'فعالیت', detail:'جزئیات',
  rotate:'چرخش توکن', revoke:'ابطال', copyLink:'کپی لینک', user:'کاربر', link:'لینک', updated:'به‌روزرسانی', revoked:'باطل‌شده', unlimited:'نامحدود', never:'بدون انقضا',
  uptime:'مدت روشن بودن', health:'سلامت', logs:'لاگ‌ها', refresh:'به‌روزرسانی', version:'نسخه', hostname:'نام سرور', network:'شبکه',
  createBackup:'ساخت پشتیبان', restore:'بازیابی', download:'دانلود', size:'حجم', date:'تاریخ', confirm:'مطمئن هستید؟',
  host:'آدرس سرور (Host)', ports:'پورت‌ها', telegramToken:'توکن ربات تلگرام', telegramChat:'شناسه چت تلگرام', language:'زبان', saved:'ذخیره شد', general:'عمومی', telegram:'تلگرام',
  event:'رویداد', actor:'انجام‌دهنده', time:'زمان', details:'جزئیات', enabled:'فعال', port:'پورت', transport:'ترابری', security:'امنیت', path:'مسیر', saveProtocol:'ذخیره پروتکل',
  passwordMismatch:'رمزها یکسان نیستند.', required:'این فیلد لازم است.', loginFailed:'ورود ناموفق بود.', unlimitedHint:'۰ یا خالی = نامحدود', expiryHint:'خالی = بدون انقضا',
  remaining:'باقی‌مانده', limit:'سقف', country:'کشور سرور', city:'شهر', detectCountry:'تشخیص خودکار کشور', manualCountry:'اصلاح دستی کشور', countryCode:'کد کشور (مثل CZ)', countryName:'نام کشور', geoUnknown:'نامشخص — هنوز تشخیص داده نشده', subLinkHint:'لینک اشتراک برای امنیت فقط هنگام ساخت یا چرخش توکن نمایش داده می‌شود؛ برای دیدن لینک جدید «چرخش توکن» را بزنید.', revealLink:'نمایش لینک جدید', healthCheck:'بررسی سلامت', latency:'تأخیر', lastChecked:'آخرین بررسی', sni:'SNI', insecure:'بدون بررسی گواهی (insecure)', pinnedCa256:'اثرانگشت گواهی pinnedCA256 (64 رقم هگز)', obfsPassword:'رمز obfs هیستریا (salamander — ضد فیلتر ایران)', wgWs:'وایرگارد روی WebSocket (ضد فیلتر ایران)', caCert:'گواهی CA اوپن‌وی‌پی‌ان (PEM)', cipher:'رمزنگاری OpenVPN (cipher)', authDigest:'هش OpenVPN (auth)', online:'آنلاین', offline:'آفلاین', unknown:'نامشخص', healthy:'سالم', unhealthy:'ناسالم', back:'بازگشت', subscriptionInfo:'اطلاعات اشتراک', configs:'کانفیگ‌ها',
} as const;
export type Key = keyof typeof fa;
const en: Record<Key,string> = {
  app:'Vireon', panel:'Management Panel', dashboard:'Dashboard', users:'Users', protocols:'Protocols', inbounds:'Inbounds', subscriptions:'Subscriptions', server:'Server', backup:'Backup', settings:'Settings', audit:'Audit & Events', logout:'Logout',
  login:'Login', setup:'Admin setup', setupHint:'Create the first admin account to get started.', username:'Username', password:'Password', confirmPassword:'Confirm password', signIn:'Sign in', createAdmin:'Create admin & sign in',
  totalUsers:'Total users', active:'Active', disabled:'Disabled', expired:'Expired', trafficUsed:'Traffic used', trafficRemaining:'Traffic remaining', traffic:'Traffic', cpu:'CPU', ram:'RAM', disk:'Disk', services:'Services', recentEvents:'Recent events', alerts:'Alerts', dailyTraffic:'Daily traffic',
  search:'Search…', all:'All', createUser:'New user', edit:'Edit', del:'Delete', enable:'Enable', disable:'Disable', extend:'Extend', addVolume:'Add volume', resetUsage:'Reset usage', bulk:'Bulk action', apply:'Apply', cancel:'Cancel', save:'Save', close:'Close',
  name:'Name', status:'Status', usage:'Usage', volume:'Volume (GB)', expiry:'Expiry', days:'days', created:'Created', actions:'Actions', note:'Note', protocol:'Protocols', prev:'Previous', next:'Next', page:'Page', of:'of', selected:'selected',
  loading:'Loading…', error:'Something went wrong', retry:'Retry', empty:'No data.', copy:'Copy', copied:'Copied', qr:'QR code', config:'Config', subscription:'Subscription', activity:'Activity', detail:'Details',
  rotate:'Rotate token', revoke:'Revoke', copyLink:'Copy link', user:'User', link:'Link', updated:'Updated', revoked:'Revoked', unlimited:'Unlimited', never:'No expiry',
  uptime:'Uptime', health:'Health', logs:'Logs', refresh:'Refresh', version:'Version', hostname:'Hostname', network:'Network',
  createBackup:'Create backup', restore:'Restore', download:'Download', size:'Size', date:'Date', confirm:'Are you sure?',
  host:'Server host', ports:'Ports', telegramToken:'Telegram bot token', telegramChat:'Telegram chat ID', language:'Language', saved:'Saved', general:'General', telegram:'Telegram',
  event:'Event', actor:'Actor', time:'Time', details:'Details', enabled:'Enabled', port:'Port', transport:'Transport', security:'Security', path:'Path', saveProtocol:'Save protocol',
  passwordMismatch:'Passwords do not match.', required:'This field is required.', loginFailed:'Login failed.', unlimitedHint:'0 or empty = unlimited', expiryHint:'Empty = no expiry',
  remaining:'Remaining', limit:'Limit', country:'Server country', city:'City', detectCountry:'Auto-detect country', manualCountry:'Manual country override', countryCode:'Country code (e.g. CZ)', countryName:'Country name', geoUnknown:'Unknown — not detected yet', subLinkHint:'For security the subscription link is shown only when created or rotated; use Rotate to reveal a new link.', revealLink:'Reveal new link', healthCheck:'Health check', latency:'Latency', lastChecked:'Last checked', sni:'SNI', insecure:'Skip cert check (insecure)', pinnedCa256:'Cert pin pinnedCA256 (64 hex)', obfsPassword:'Hysteria obfs password (salamander, anti-DPI)', wgWs:'WireGuard over WebSocket (anti-DPI)', caCert:'OpenVPN CA certificate (PEM)', cipher:'OpenVPN cipher', authDigest:'OpenVPN auth digest', online:'Online', offline:'Offline', unknown:'Unknown', healthy:'Healthy', unhealthy:'Unhealthy', back:'Back', subscriptionInfo:'Subscription info', configs:'Configs',
};
const dict = { fa, en };
interface Ctx { lang: Lang; setLang:(l:Lang)=>void; t:(k:Key)=>string; dir:'rtl'|'ltr'; locale:string }
const I18nCtx = createContext<Ctx>({lang:'fa',setLang:()=>{},t:k=>fa[k],dir:'rtl',locale:'fa-IR'});
export function I18nProvider({children}:{children:React.ReactNode}){
  const [lang,setLangState]=useState<Lang>(()=> (localStorage.getItem('vireon-lang')==='en'?'en':'fa'));
  const setLang=(l:Lang)=>{ setLangState(l); localStorage.setItem('vireon-lang',l); };
  useEffect(()=>{ document.documentElement.lang=lang; document.documentElement.dir=lang==='fa'?'rtl':'ltr'; },[lang]);
  const value:Ctx={lang,setLang,t:k=>dict[lang][k]??k,dir:lang==='fa'?'rtl':'ltr',locale:lang==='fa'?'fa-IR':'en-US'};
  return <I18nCtx.Provider value={value}>{children}</I18nCtx.Provider>;
}
export const useI18n=()=>useContext(I18nCtx);
