import { useEffect, useState } from 'react';
import { api, unwrap, pick } from '../lib/api';
import { useI18n, Lang } from '../lib/i18n';
import { btnGhost, btnPrimary, Card, ErrorBox, input, label, Spinner, useFetch, errMsg } from '../lib/ui';

const PORT_FIELDS = [
  ['panel_port', 'Panel'], ['vless_port', 'VLESS'], ['vmess_port', 'VMess'], ['trojan_port', 'Trojan'],
  ['shadowsocks_port', 'Shadowsocks'], ['hysteria2_port', 'Hysteria2'], ['wireguard_port', 'WireGuard'], ['mtproto_port', 'MTProto'],
] as const;

export default function Settings() {
  const { t, lang, setLang } = useI18n();
  const { data, error, loading, reload } = useFetch(async () => unwrap(await api.get('/settings')));
  const [host, setHost] = useState('');
  const [ports, setPorts] = useState<Record<string, string>>({});
  const [tgToken, setTgToken] = useState('');
  const [tgChat, setTgChat] = useState('');
  const [tgConfigured, setTgConfigured] = useState(false);
  const [msg, setMsg] = useState(''); const [busy, setBusy] = useState(false);
  const [geo, setGeo] = useState<any>(null);
  const [geoCode, setGeoCode] = useState(''); const [geoName, setGeoName] = useState('');
  const [geoCity, setGeoCity] = useState(''); const [geoMsg, setGeoMsg] = useState('');
  useEffect(() => {
    if (!data) return;
    const d = data.settings ?? data;
    setHost(String(pick(d, 'server_host', 'host', 'domain') ?? ''));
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
    // Never prefill a secret token; API should not return it.
  }, [data]);
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const save = async () => {
    setBusy(true); setMsg('');
    const body: any = { server_host: host, host, language: lang, telegram_chat_id: tgChat };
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
      else setGeoMsg('✓ ' + (r?.geo?.flag ?? '') + ' ' + (r?.geo?.country_name ?? ''));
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
  return <div className="grid lg:grid-cols-2 gap-4 items-start">
    <Card>
      <h3 className="font-bold mb-4">{t('general')}</h3>
      <label className={label}>{t('host')}</label>
      <input className={input} value={host} onChange={e => setHost(e.target.value)} dir="ltr" placeholder="example.com" />
      <label className={`${label} mt-4`}>{t('language')}</label>
      <select className={input} value={lang} onChange={e => setLang(e.target.value as Lang)}>
        <option value="fa">فارسی</option><option value="en">English</option>
      </select>
      <h4 className="font-bold mt-6 mb-3">{t('ports')}</h4>
      <div className="grid grid-cols-2 gap-3">{PORT_FIELDS.map(([k, name]) =>
        <div key={k}><label className={label}><span dir="ltr">{name}</span></label>
          <input className={input} type="number" min="1" max="65535" dir="ltr"
            value={ports[k] ?? ''} onChange={e => setPorts({ ...ports, [k]: e.target.value })} /></div>)}</div>
    </Card>
    <Card>
      <h3 className="font-bold mb-4">{t('telegram')}</h3>
      <label className={label}>{t('telegramToken')}{tgConfigured ? ' ✓' : ''}</label>
      <input className={input} type="password" value={tgToken} onChange={e => setTgToken(e.target.value)} dir="ltr"
        placeholder={tgConfigured ? '••••••••' : ''} autoComplete="off" />
      <label className={`${label} mt-4`}>{t('telegramChat')}</label>
      <input className={input} value={tgChat} onChange={e => setTgChat(e.target.value)} dir="ltr" />
      <div className="flex items-center gap-3 mt-6">
        <button className={btnPrimary} onClick={save} disabled={busy}>{busy ? '…' : t('save')}</button>
        {msg && <span className="text-sm text-muted">{msg}</span>}
      </div>
    </Card>
    <Card>
      <h3 className="font-bold mb-4">{t('country')}</h3>
      <p className="text-lg font-bold mb-1">
        {geo?.status === 'unknown' || !geo
          ? <>🌐 <span className="text-muted text-sm font-normal">{t('geoUnknown')}</span></>
          : <>{geo.flag} {geo.country_name}{geo.city ? ` — ${geo.city}` : ''}
              {geo.manual ? <span className="text-muted text-xs"> ({t('manualCountry')})</span> : null}</>}
      </p>
      {geo?.ip ? <p className="text-xs text-muted mb-3" dir="ltr">{geo.ip}</p> : null}
      <button className={btnGhost} onClick={detectGeo} disabled={busy}>{t('detectCountry')}</button>
      <h4 className="font-bold mt-6 mb-3">{t('manualCountry')}</h4>
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('countryCode')}</label>
          <input className={input} value={geoCode} maxLength={2} dir="ltr"
            onChange={e => setGeoCode(e.target.value.toUpperCase())} placeholder="CZ" /></div>
        <div><label className={label}>{t('countryName')}</label>
          <input className={input} value={geoName} dir="ltr"
            onChange={e => setGeoName(e.target.value)} placeholder="Czechia" /></div>
        <div className="col-span-2"><label className={label}>{t('city')}</label>
          <input className={input} value={geoCity} dir="ltr"
            onChange={e => setGeoCity(e.target.value)} placeholder="Prague" /></div>
      </div>
      <div className="flex items-center gap-3 mt-4">
        <button className={btnPrimary} onClick={saveGeo} disabled={busy}>{t('save')}</button>
        {geoMsg && <span className="text-sm text-muted" dir="auto">{geoMsg}</span>}
      </div>
    </Card>
  </div>;
}
