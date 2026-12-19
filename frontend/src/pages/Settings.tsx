import { useEffect, useState } from 'react';
import { api, unwrap, pick } from '../lib/api';
import { useI18n, Lang } from '../lib/i18n';
import { btnPrimary, Card, ErrorBox, input, label, Spinner, useFetch, errMsg } from '../lib/ui';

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
  </div>;
}
