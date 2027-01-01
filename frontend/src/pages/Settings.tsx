import { useEffect, useState } from 'react';
import { api, unwrap, pick, fmtDate, listOf } from '../lib/api';
import { useI18n, Lang } from '../lib/i18n';
import { btnGhost, btnPrimary, Card, ErrorBox, input, label, Spinner, useFetch, errMsg } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const boltBtn = 'bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98]';
const ghostBtn = 'bolt-cut-sm hover:border-accent/60 hover:text-accentText hover:bg-accent/10 hover:shadow-ice active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const headBolt = 'flex items-center gap-2.5 font-extrabold tracking-tight text-text before:h-5 before:w-[3px] before:shrink-0 before:bg-gradient-to-b before:from-primary before:to-accent before:[clip-path:polygon(0_0,100%_0,100%_65%,0_100%)] before:content-[\'\']';
const fieldBolt = 'bolt-cut-sm bg-ink/70 hover:border-accent/50 focus:!border-accent';

const NOTIFY_FIELDS = [
  ['expiry', 'notifyExpiry'], ['volume', 'notifyVolume'], ['core', 'notifyCore'],
  ['disk', 'notifyDisk'], ['ram', 'notifyRam'], ['backup', 'notifyBackup'],
  ['operator', 'notifyOperator'], ['user_created', 'notifyUserCreated'],
  ['login_failed', 'notifyLoginFailed'],
] as const;

const PORT_FIELDS = [
  ['panel_port', 'Panel'], ['vless_port', 'VLESS'], ['vmess_port', 'VMess'], ['trojan_port', 'Trojan'],
  ['shadowsocks_port', 'Shadowsocks'], ['wireguard_port', 'WireGuard'], ['mtproto_port', 'MTProto'],
] as const;

export default function Settings() {
  const { t, lang, setLang } = useI18n();
  const { data, error, loading, reload } = useFetch(async () => unwrap(await api.get('/settings')));
  const [host, setHost] = useState('');
  const [entryMode, setEntryMode] = useState('legacy');
  const [entryIp, setEntryIp] = useState('');
  const [entryDomain, setEntryDomain] = useState('');
  const [frontDomain, setFrontDomain] = useState('');
  const [entryPort, setEntryPort] = useState('443');
  const [cdnDomain,setCdnDomain]=useState(''); const [cdnIps,setCdnIps]=useState(''); const [realityDest,setRealityDest]=useState('www.microsoft.com:443'); const [realitySni,setRealitySni]=useState('www.microsoft.com'); const [xhttpMode,setXhttpMode]=useState('stream-one');
  const [ports, setPorts] = useState<Record<string, string>>({});
  const [tgToken, setTgToken] = useState('');
  const [tgChat, setTgChat] = useState('');
  const [tgConfigured, setTgConfigured] = useState(false);
  const [msg, setMsg] = useState(''); const [busy, setBusy] = useState(false);
  const [geo, setGeo] = useState<any>(null);
  const [geoCode, setGeoCode] = useState(''); const [geoName, setGeoName] = useState('');
  const [geoCity, setGeoCity] = useState(''); const [geoMsg, setGeoMsg] = useState('');
  const [tlsPath, setTlsPath] = useState('');
  const [timezone, setTimezone] = useState('Asia/Tehran');
  const [panelHttps, setPanelHttps] = useState(false);
  const [retentionDays, setRetentionDays] = useState('90');
  const [updateUrl, setUpdateUrl] = useState('');
  const [versionInfo, setVersionInfo] = useState<any>(null);
  const [notifications, setNotifications] = useState<Record<string, boolean>>({});
  const [secretEncrypted, setSecretEncrypted] = useState(false);
  const { data: sessionsData, reload: reloadSessions } =
    useFetch(async () => listOf(await api.get('/auth/sessions')));
  useEffect(() => {
    if (!data) return;
    const d = data.settings ?? data;
    setHost(String(pick(d, 'server_host', 'host', 'domain') ?? ''));
    setEntryMode(String(d.entry_mode ?? 'legacy'));
    setEntryIp(String(d.entry_public_ip ?? ''));
    setEntryDomain(String(d.entry_domain ?? ''));
    setFrontDomain(String(d.front_domain ?? ''));
    setEntryPort(String(d.entry_port ?? 443)); setCdnDomain(String(d.cdn_domain??'')); setCdnIps(String(d.cdn_edge_ips??'')); setRealityDest(String(d.reality_dest??'www.microsoft.com:443')); setRealitySni(String(d.reality_sni??'www.microsoft.com')); setXhttpMode(String(d.xhttp_direct_mode??'stream-one'));
    const p: Record<string, string> = {};
    for (const [k] of PORT_FIELDS) {
      const v = pick(d, k) ?? d.ports?.[k.replace('_port', '')] ?? d.ports?.[k];
      if (v !== undefined) p[k] = String(v);
    }
    setPorts(p);
    setTgChat(String(pick(d, 'telegram_chat_id', 'telegram_chat') ?? d.telegram?.chat_id ?? ''));
    setTgConfigured(Boolean(pick(d, 'telegram_token_configured', 'telegram_bot_token_configured') ?? d.telegram?.configured));
    setGeo(d.geo ?? null);
    setGeoCode(String(d.geo?.country_code ?? ''));
    setGeoName(d.geo?.status === 'unknown' ? '' : String(d.geo?.country_name ?? ''));
    setGeoCity(String(d.geo?.city ?? ''));
    setTlsPath(String(pick(d, 'tls_cert_path') ?? ''));
    setTimezone(String(pick(d, 'timezone') ?? 'Asia/Tehran'));
    setPanelHttps(Boolean(d.panel_https));
    setRetentionDays(String(d.data_retention_days ?? 90));
    setUpdateUrl(String(d.update_url ?? ''));
    setNotifications(d.notifications ?? {});
    setSecretEncrypted(Boolean(d.secret_encryption_configured));
    // Never prefill a secret token; API should not return it.
  }, [data]);
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const save = async () => {
    setBusy(true); setMsg('');
    const body: any = { server_host: host, host, language: lang, telegram_chat_id: tgChat, tls_cert_path: tlsPath,
      timezone, panel_https: panelHttps, data_retention_days: Number(retentionDays || 0),
      update_url: updateUrl, notifications, entry_mode: entryMode, entry_public_ip: entryIp, entry_domain: entryDomain, entry_port: Number(entryPort || 443), cdn_domain: cdnDomain, cdn_edge_ips: cdnIps, reality_dest: realityDest, reality_sni: realitySni, xhttp_direct_mode: xhttpMode };
    for (const [k] of PORT_FIELDS) if (ports[k]) body[k] = Number(ports[k]);
    if (tgToken) body.telegram_bot_token = tgToken;
    try { await api.put('/settings', body); setMsg('✓ ' + t('saved')); setTgToken(''); reload(); }
    catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const detectGeo = async () => {
    setBusy(true); setGeoMsg('');
    try {
      const r: any = await api.post('/server/geo/detect', { force: true });
      if (r?.error) setGeoMsg(r.error);
      else setGeoMsg('✓ ' + (r?.geo?.flag ?? '') + ' ' + (r?.geo?.country_name ?? '')
        + (r?.warning ? ' — ' + r.warning : ''));
      reload();
    } catch (e) { setGeoMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const saveGeo = async () => {
    setBusy(true); setGeoMsg('');
    try {
      await api.put('/settings', { geo_country_code: geoCode, geo_country_name: geoName, geo_city: geoCity });
      setGeoMsg('✓ ' + t('saved')); reload();
    } catch (e) { setGeoMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const checkUpdate = async () => {
    setBusy(true);
    try { setVersionInfo(await api.get('/version')); }
    catch (e) { setVersionInfo({ error: errMsg(e) }); } finally { setBusy(false); }
  };
  const runMaintenance = async () => {
    setBusy(true); setMsg('');
    try { await api.post('/settings/maintenance', {}); setMsg('✓ ' + t('saved')); reload(); }
    catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const runCleanup = async () => {
    setBusy(true); setMsg('');
    try { await api.post('/settings/cleanup', {}); setMsg('✓ ' + t('saved')); }
    catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const revokeSession = async (id: any) => {
    setBusy(true);
    try { await api.del(`/auth/sessions/${id}`); await reloadSessions(); }
    catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const forceLogout = async () => {
    setBusy(true);
    try { await api.post('/auth/force-logout', {}); await reloadSessions(); }
    catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  return <div className="grid lg:grid-cols-2 gap-4 sm:gap-5 items-start">
    <Card className={cardBolt}>
      <h3 className={`${headBolt} mb-4`}>{t('general')}</h3>
      <label className={label}>{t('host')}</label>
      <input className={`${input} ${fieldBolt}`} value={host} onChange={e => setHost(e.target.value)} dir="ltr" placeholder="example.com" />
      <h4 className={`${headBolt} mt-6 mb-2`}>{lang === 'fa' ? 'حالت ورودی' : 'Entry mode'}</h4>
      <div className="flex gap-2 flex-wrap">
        {[['legacy', lang === 'fa' ? 'فعلی' : 'Legacy'], ['ip', lang === 'fa' ? 'بدون دامنه (IP)' : 'IP Mode'], ['domain', lang === 'fa' ? 'با دامنه' : 'Domain Mode']].map(([v, l]) =>
          <button key={v} type="button" className={entryMode === v ? `${btnPrimary} ${boltBtn}` : `${btnGhost} ${ghostBtn}`} onClick={() => setEntryMode(v)}>{l}</button>)}
      </div>
      <p className="text-xs text-muted mt-2">{lang === 'fa'
        ? 'تغییر حالت کانفیگ‌های قبلی را خراب نمی‌کند؛ فقط پیش‌فرض اینباندهای جدید عوض می‌شود. در حالت IP همه ترنسپورت‌های HTTP روی یک پورت ورودی‌اند (بدون TLS).'
        : 'Switching never rewrites existing configs; it only sets defaults for new inbounds. IP Mode shares one entry port for HTTP transports (no TLS).'}</p>
      {entryMode === 'ip' && <><label className={`${label} mt-3`}>{lang === 'fa' ? 'IP عمومی سرور' : 'Public server IP'}</label>
        <input className={`${input} ${fieldBolt}`} value={entryIp} onChange={e => setEntryIp(e.target.value)} dir="ltr" placeholder="203.0.113.10" /></>}
      <label className={`${label} mt-3`}>{lang === 'fa' ? 'دامنه ورودی (front)' : 'Entry (front) domain'}</label>
      <input className={`${input} ${fieldBolt}`} value={entryDomain} onChange={e => setEntryDomain(e.target.value)} dir="ltr" placeholder="vpn.example.com" />
      <p className="text-xs text-muted mt-1">{lang === 'fa'
        ? `اگر دامنه front در محیط سرور تنظیم نشده باشد، همین دامنه برای لینک‌ها و مسیرهای nginx استفاده می‌شود و اینباندهای دامنه‌ای به آن منتقل می‌شوند.${frontDomain ? ` دامنه front فعلی: ${frontDomain}` : ''}`
        : `When no front domain is set in the server environment, this domain is used for links and nginx routes and domain inbounds move to it.${frontDomain ? ` Current front domain: ${frontDomain}` : ''}`}</p>
      {entryMode !== 'legacy' && <><label className={`${label} mt-3`}>{lang === 'fa' ? 'پورت ورودی اصلی' : 'Main entry port'}</label>
        <input className={`${input} ${fieldBolt}`} type="number" min="1" max="65535" value={entryPort} onChange={e => setEntryPort(e.target.value)} dir="ltr" /></>}
      <label className={`${label} mt-4`}>{t('language')}</label>
      <select className={`${input} ${fieldBolt}`} value={lang} onChange={e => setLang(e.target.value as Lang)}>
        <option value="fa">فارسی</option><option value="en">English</option>
      </select>
      <label className={`${label} mt-4`}>{t('timezone')}</label>
      <input className={`${input} ${fieldBolt}`} value={timezone} onChange={e => setTimezone(e.target.value)} dir="ltr" placeholder="Asia/Tehran" />
      <label className="flex items-center gap-2 mt-4 text-sm cursor-pointer">
        <input type="checkbox" checked={panelHttps} onChange={e => setPanelHttps(e.target.checked)} />
        {t('panelHttps')}
      </label>
      <label className={`${label} mt-4`}>{t('dataRetention')}</label>
      <input className={`${input} ${fieldBolt}`} type="number" min="0" max="3650" dir="ltr"
        value={retentionDays} onChange={e => setRetentionDays(e.target.value)} />
      <label className={`${label} mt-4`}>{t('updateUrl')}</label>
      <input className={`${input} ${fieldBolt}`} value={updateUrl} onChange={e => setUpdateUrl(e.target.value)} dir="ltr" placeholder="https://…" />
      <div className="flex flex-wrap items-center gap-2 mt-4">
        <button className={`${btnGhost} ${ghostBtn}`} onClick={checkUpdate} disabled={busy}>{t('checkUpdate')}</button>
        <button className={`${btnGhost} ${ghostBtn}`} onClick={runMaintenance} disabled={busy}>{t('runMaintenance')}</button>
        <button className={`${btnGhost} ${ghostBtn}`} onClick={runCleanup} disabled={busy}>{t('runCleanup')}</button>
      </div>
      {versionInfo && <p className="text-sm text-muted mt-3" dir="auto">
        {t('currentVersion')}: <span dir="ltr">{versionInfo.version ?? '—'}</span>
        {versionInfo.update_configured
          ? <> · {t('latestVersion')}: <span dir="ltr">{versionInfo.latest_version ?? '—'}</span>
              {versionInfo.update_available ? <> · <b className="text-primaryText">{t('updateAvailable')}</b></> : null}
              {versionInfo.error ? <> · <span dir="ltr">{versionInfo.error}</span></> : null}</>
          : <> · {t('noUpdateUrl')}</>}
      </p>}
      <h4 className={`${headBolt} mt-6 mb-2`}>CDN / XHTTP / Reality</h4>
      <label className={label}>CDN domain (Arvan)</label><input className={`${input} ${fieldBolt}`} dir="ltr" value={cdnDomain} onChange={e=>setCdnDomain(e.target.value)} placeholder="cdn.example.com" />
      <label className={`${label} mt-3`}>CDN edge IPs</label><input className={`${input} ${fieldBolt}`} dir="ltr" value={cdnIps} onChange={e=>setCdnIps(e.target.value)} placeholder="185.143.235.122,..." />
      <label className={`${label} mt-3`}>XHTTP direct mode</label><select className={`${input} ${fieldBolt}`} value={xhttpMode} onChange={e=>setXhttpMode(e.target.value)}>{['stream-one','stream-up','packet-up','auto'].map(m=><option key={m}>{m}</option>)}</select>
      <p className="text-xs text-muted mt-1">CDN XHTTP همیشه packet-up است؛ Direct طبق این انتخاب.</p>
      <label className={`${label} mt-3`}>Reality SNI</label><input className={`${input} ${fieldBolt}`} dir="ltr" value={realitySni} onChange={e=>setRealitySni(e.target.value)} />
      <label className={`${label} mt-3`}>Reality dest</label><input className={`${input} ${fieldBolt}`} dir="ltr" value={realityDest} onChange={e=>setRealityDest(e.target.value)} />
      <h4 className={`${headBolt} mt-6 mb-3`}>{t('ports')}</h4>
      <div className="grid grid-cols-2 gap-3">{PORT_FIELDS.map(([k, name]) =>
        <div key={k}><label className={label}><span dir="ltr">{name}</span></label>
          <input className={`${input} ${fieldBolt}`} type="number" min="1" max="65535" dir="ltr"
            value={ports[k] ?? ''} onChange={e => setPorts({ ...ports, [k]: e.target.value })} /></div>)}</div>
    </Card>
    <Card className={cardBolt}>
      <h3 className={`${headBolt} mb-4`}>{t('telegram')}</h3>
      <label className={label}>{t('telegramToken')}{tgConfigured ? ' ✓' : ''}</label>
      <input className={`${input} ${fieldBolt}`} type="password" value={tgToken} onChange={e => setTgToken(e.target.value)} dir="ltr"
        placeholder={tgConfigured ? '••••••••' : ''} autoComplete="off" />
      <label className={`${label} mt-4`}>{t('tlsCert')} (path)</label>
      <input className={`${input} ${fieldBolt}`} value={tlsPath} onChange={e => setTlsPath(e.target.value)} dir="ltr"
        placeholder="/etc/letsencrypt/live/example.com/fullchain.pem" autoComplete="off" />
      <label className={`${label} mt-4`}>{t('telegramChat')}</label>
      <input className={`${input} ${fieldBolt}`} value={tgChat} onChange={e => setTgChat(e.target.value)} dir="ltr" />
      {secretEncrypted && <p className="text-xs text-success mt-2">🔒 {t('secretEncrypted')}</p>}
      <h4 className={`${headBolt} mt-6 mb-3`}>{t('notifications')}</h4>
      <div className="grid sm:grid-cols-2 gap-2">
        {NOTIFY_FIELDS.map(([key, labelKey]) =>
          <label key={key} className="flex items-center gap-2 text-sm cursor-pointer bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut-sm px-3 py-2.5">
            <input type="checkbox" checked={notifications[key] !== false}
              onChange={e => setNotifications({ ...notifications, [key]: e.target.checked })} />
            {t(labelKey as any)}
          </label>)}
      </div>
      <div className="flex flex-wrap items-center gap-3 mt-6">
        <button className={`${btnPrimary} ${boltBtn} max-sm:flex-1`} onClick={save} disabled={busy}>{busy ? '…' : '⚡ ' + t('save')}</button>
        {msg && <span className="text-sm text-muted">{msg}</span>}
      </div>
    </Card>
    <Card className={cardBolt}>
      <h3 className={`${headBolt} mb-4`}>{t('country')}</h3>
      <p className="text-lg font-extrabold mb-1 bg-ink/50 border border-lineSoft bolt-cut px-3.5 py-2.5">
        {geo?.status === 'unknown' || !geo
          ? <>🌐 <span className="text-muted text-sm font-normal">{t('geoUnknown')}</span></>
          : <>{geo.flag} {geo.country_name}{geo.city ? ` — ${geo.city}` : ''}
              {geo.manual ? <span className="text-muted text-xs bg-ink/60"> ({t('manualCountry')})</span> : null}</>}
      </p>
      {geo?.ip ? <p className="text-xs text-muted mb-3" dir="ltr">{geo.ip}</p> : null}
      <div className="flex flex-wrap gap-2">
        <button className={`${btnGhost} ${ghostBtn}`} onClick={detectGeo} disabled={busy}>{t('detectCountry')}</button>
        {geo?.manual && <button className={`${btnGhost} ${ghostBtn}`} disabled={busy} onClick={async () => {
          setBusy(true); setGeoMsg('');
          try {
            await api.put('/settings', { geo_manual: false, geo_country_code: '', geo_country_name: '' });
            await detectGeo();
          } catch (e) { setGeoMsg(errMsg(e)); } finally { setBusy(false); }
        }}>{t('geoClearManual')}</button>}
      </div>
      <h4 className={`${headBolt} mt-6 mb-3`}>{t('manualCountry')}</h4>
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('countryCode')}</label>
          <input className={`${input} ${fieldBolt}`} value={geoCode} maxLength={2} dir="ltr"
            onChange={e => setGeoCode(e.target.value.toUpperCase())} placeholder="CZ" /></div>
        <div><label className={label}>{t('countryName')}</label>
          <input className={`${input} ${fieldBolt}`} value={geoName} dir="ltr"
            onChange={e => setGeoName(e.target.value)} placeholder="Czechia" /></div>
        <div className="col-span-2"><label className={label}>{t('city')}</label>
          <input className={`${input} ${fieldBolt}`} value={geoCity} dir="ltr"
            onChange={e => setGeoCity(e.target.value)} placeholder="Prague" /></div>
      </div>
      <div className="flex items-center gap-3 mt-4">
        <button className={`${btnPrimary} ${boltBtn} max-sm:flex-1`} onClick={saveGeo} disabled={busy}>{t('save')}</button>
        {geoMsg && <span className="text-sm text-muted" dir="auto">{geoMsg}</span>}
      </div>
    </Card>
    <Card className={cardBolt}>
      <h3 className={`${headBolt} mb-4`}>{t('sessions')}</h3>
      <div className="space-y-2">
        {(sessionsData ?? []).map((sess: any) =>
          <div key={sess.id} className="flex flex-wrap items-center gap-2 border border-lineSoft bg-ink/50 hover:border-accent/40 transition bolt-cut px-3 py-2.5 text-sm">
            <span className="font-medium" dir="ltr">{sess.username}</span>
            <span className="text-muted text-xs bg-ink/60" dir="ltr">{sess.ip || '—'}</span>
            <span className="text-muted text-xs bg-ink/60">{fmtDate(sess.created_at, lang === 'fa' ? 'fa-IR' : 'en-US')}</span>
            {sess.current && <span className="text-success text-xs">● {t('currentSession')}</span>}
            <button className={`${btnGhost} ${ghostBtn} !px-2.5 !py-1 text-xs ms-auto`} disabled={busy}
              onClick={() => revokeSession(sess.id)}>{t('revokeSession')}</button>
          </div>)}
        {(sessionsData ?? []).length === 0 && <p className="text-muted text-sm">—</p>}
      </div>
      <button className={`${btnGhost} ${ghostBtn} mt-4`} onClick={forceLogout} disabled={busy}>{t('forceLogout')}</button>
    </Card>
  </div>;
}
