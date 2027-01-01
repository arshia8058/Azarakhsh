import { useEffect, useState } from 'react';
import { api, listOf } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, btnPrimary, Card, Confirm, Empty, ErrorBox, input, label, Modal, Spinner, useFetch, errMsg } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const boltBtn = 'bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98]';
const ghostBtn = 'bolt-cut-sm hover:border-accent/60 hover:text-accentText hover:bg-accent/10 hover:shadow-ice active:scale-[.98]';
const dangerBtn = 'bolt-cut-sm active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const fieldBolt = 'bolt-cut-sm bg-ink/70 hover:border-accent/50 focus:!border-accent';

const PROTOCOLS = ['vless', 'vmess', 'trojan', 'shadowsocks'];
const TRANSPORTS = ['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp'];
const SECURITIES = ['none', 'tls', 'reality'];
const blank: any = { mode: 'domain', tag: '', name: '', protocol: 'vless', transport: 'ws', security: 'tls', port: '', path: '', host: '', sni: '', enabled: true, extra: {} };
const DOMAIN_TRANSPORTS = ['ws', 'xhttp', 'httpupgrade', 'grpc'];
// Domain topology however the inbound was created (legacy/manual rows
// may lack extra.mode/public_port): always shown/served on the front
// port (VIREON_FRONT_PORT from the API, default 443; legacy 443 rows
// still count).
const isIpInbound = (ib: any) => DOMAIN_TRANSPORTS.includes(ib?.transport) && ib?.extra?.mode === 'ip';
const isDomainInbound = (ib: any, frontPort = 443) => !isIpInbound(ib) && DOMAIN_TRANSPORTS.includes(ib?.transport) && (
  ib?.extra?.mode === 'domain' || ib?.extra?.bridge === true ||
  ib?.extra?.tls_mode === 'proxy' || Number(ib?.extra?.public_port) === 443 ||
  Number(ib?.extra?.public_port) === frontPort ||
  (ib?.security === 'tls' && Number(ib?.port) >= 11001 && Number(ib?.port) <= 11999 &&
   Boolean(ib?.path) && Boolean(ib?.host) && !/^[0-9.]+$/.test(ib.host)));

export default function Inbounds() {
  const { t } = useI18n();
  const { data, error, loading, reload } = useFetch(() => api.get('/inbounds'));
  const [form, setForm] = useState<any>(null);
  const [msg, setMsg] = useState(''); const [busy, setBusy] = useState(false);
  const [confirmDel, setConfirmDel] = useState<any>(null);
  const [ports, setPorts] = useState<any[]>([]);
  useEffect(() => {
    if (!form) return;
    api.get('/inbounds/ports')
      .then((d: any) => setPorts(Array.isArray(d?.available) ? d.available : []))
      .catch(() => setPorts([]));
  }, [Boolean(form)]);
  const items = listOf(data);
  const frontPort = Number(data?.front_port) || 443;
  const set = (k: string, v: any) => setForm((f: any) => ({ ...f, [k]: v }));
  const setExtra = (k: string, v: string) => setForm((f: any) => ({ ...f, extra: { ...(f.extra ?? {}), [k]: v } }));
  const save = async () => {
    setBusy(true); setMsg('');
    const extra = { ...(form.extra ?? {}) };
    if (extra.public_port === '' || extra.public_port == null) delete extra.public_port;
    else extra.public_port = Number(extra.public_port);
    const isIp = form.mode === 'ip' || isIpInbound(form);
    const isDomain = !isIp && (form.mode === 'domain' || isDomainInbound(form, frontPort));
    const body: any = { ...form, extra };
    if (isIp) {
      body.mode = 'ip'; body.security = 'none';
      if (!form.id) { delete body.port; delete body.path; delete body.tag; }
    } else if (isDomain) {
      // Domain mode: panel auto-assigns internal port/path/host/SNI.
      body.mode = 'domain'; body.security = 'tls';
      if (!form.id) { delete body.port; delete body.path; delete body.host; delete body.sni; delete body.tag; }
    } else {
      if (!form.id) body.mode = 'direct'; else delete body.mode;
      body.port = Number(form.port);
    }
    try {
      if (form.id) await api.put(`/inbounds/${form.id}`, body);
      else await api.post('/inbounds', body);
      setForm(null); reload();
    } catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const toggle = async (ib: any) => { await api.put(`/inbounds/${ib.id}`, { enabled: !ib.enabled }); reload(); };
  const del = async (ib: any) => { await api.del(`/inbounds/${ib.id}`); reload(); };
  const field = (lbl: string, k: string, type = 'text') => <div><label className={label}>{lbl}</label>
    <input className={`${input} ${fieldBolt}`} type={type} value={form[k] ?? ''} onChange={e => set(k, e.target.value)} dir="ltr" /></div>;
  const select = (lbl: string, k: string, opts: string[]) => <div><label className={label}>{lbl}</label>
    <select className={`${input} ${fieldBolt}`} value={form[k]} onChange={e => set(k, e.target.value)}>
      {opts.map(o => <option key={o} value={o}>{o}</option>)}</select></div>;
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  return <div className="space-y-4 sm:space-y-5">
    <div className="flex gap-2">
      <button className={`${btnPrimary} ${boltBtn} max-sm:w-full`} onClick={() => setForm({ ...blank })}>⚡ + {t('inbounds')}</button>
    </div>
    <Card className={`${cardBolt} !p-0`}>{items.length === 0 ? <Empty /> :
      <div className="overflow-x-auto"><table className="w-full text-sm min-w-[760px]">
        <thead><tr className="text-muted text-xs bg-ink/60">
          <th className="text-start p-2">Tag</th><th className="text-start p-2">{t('protocol')}</th>
          <th className="text-start p-2">{t('transport')}</th><th className="text-start p-2">{t('security')}</th>
          <th className="text-start p-2">{t('port')}</th><th className="text-start p-2">{t('status')}</th>
          <th className="text-start p-2">{t('actions')}</th></tr></thead>
        <tbody>{items.map((ib: any) => <tr key={ib.id} className="border-t border-lineSoft hover:bg-accent/10 transition">
          <td className="p-3 font-mono font-bold text-primaryText" dir="ltr">{ib.tag}</td>
          <td className="p-3 font-semibold" dir="ltr">{ib.protocol}</td><td className="p-3 text-accentText" dir="ltr">{ib.transport}</td>
          <td className="p-3" dir="ltr">{ib.security}</td><td className="p-2">{isIpInbound(ib) ? <span dir="ltr">{ib.extra?.public_host || ib.host}:{ib.extra?.public_port}</span> : isDomainInbound(ib, frontPort) ? <span dir="ltr">{(ib.extra?.public_host || ib.host || data?.domain || '')}:{frontPort}</span> : ib.port}</td>
          <td className="p-2"><Badge value={ib.enabled ? 'enabled' : 'disabled'} /></td>
          <td className="p-2"><div className="flex gap-1.5">
            <button className={`${btnGhost} ${ghostBtn}`} onClick={() => setForm({ ...ib })}>{t('edit')}</button>
            <button className={`${btnGhost} ${ghostBtn}`} onClick={() => toggle(ib)}>{ib.enabled ? t('disable') : t('enable')}</button>
            <button className={`${btnDanger} ${dangerBtn}`} onClick={() => setConfirmDel(ib)}>{t('del')}</button>
          </div></td></tr>)}</tbody>
      </table></div>}
    </Card>
    {form && <Modal title={t('inbounds')} onClose={() => setForm(null)}>
      {(() => { const isNew = !form.id;
        const isIp = form.mode === 'ip' || isIpInbound(form);
        const isDomain = isIp || form.mode === 'domain' || isDomainInbound(form, frontPort);
        const transports = isDomain
          ? (form.protocol === 'shadowsocks' ? ['ws'] : DOMAIN_TRANSPORTS)
          : TRANSPORTS;
        return <div className="grid sm:grid-cols-2 gap-3">
        {isNew && <div className="sm:col-span-2">
          <div className="grid grid-cols-3 gap-2">
            {(['domain', 'ip', 'direct'] as const).map(m =>
              <button type="button" key={m}
                className={`border bolt-cut-sm px-3 py-2.5 text-sm font-bold cursor-pointer transition hover:border-accent/50 ${form.mode === m ? 'border-primary/70 text-primaryText bg-gradient-to-l from-primary/20 to-accent/10 shadow-glow' : 'border-line text-muted'}`}
                onClick={() => setForm((f: any) => ({ ...f, mode: m,
                  transport: m !== 'direct' && !DOMAIN_TRANSPORTS.includes(f.transport) ? 'ws' : f.transport,
                  security: m === 'domain' ? 'tls' : m === 'ip' ? 'none' : f.security }))}>
                {m === 'domain' ? `${t('inboundModeDomain')} (${frontPort})` : m === 'ip' ? `IP (${data?.entry_port ?? 443})` : t('inboundModeDirect')}
              </button>)}
          </div>
          <p className="text-[11px] text-muted mt-1">{isDomain ? t('inboundDomainHint') : t('inboundDirectHint')}</p>
        </div>}
        {!isNew && isDomain && <p className="sm:col-span-2 text-[11px] text-muted">
          {t('inboundDomainSummary')} <span dir="ltr">{form.extra?.public_host || form.host}:{frontPort}{form.path}</span></p>}
        {!isDomain && field('Tag', 'tag')}
        {field(t('name'), 'name')}
        {select(t('protocol'), 'protocol', PROTOCOLS)}
        {select(t('transport'), 'transport', transports)}
        {!isDomain && select(t('security'), 'security', SECURITIES)}
        {!isDomain && <>
        <div className="sm:col-span-2"><label className={label}>{t('openPorts')}</label>
          {ports.length > 0 && <div className="flex flex-wrap gap-2 mb-2">{ports.map((p: any) =>
            <button type="button" key={p.port} title={p.source === 'allocated' ? t('allocatedPort') : t('freePort')}
              className={`border bolt-cut-sm px-2.5 py-1.5 text-xs font-bold cursor-pointer transition hover:border-accent/50 ${Number(form.port) === p.port ? 'border-primary/70 text-primaryText bg-gradient-to-l from-primary/20 to-accent/10 shadow-glow' : 'border-line text-muted'}`}
              onClick={() => set('port', p.port)}>
              <span dir="ltr">{p.port}</span>{' '}
              <span className="opacity-70">{p.source === 'allocated' ? '●' : '○'}</span>
            </button>)}</div>}
          <input className={`${input} ${fieldBolt}`} type="number" dir="ltr" placeholder={t('customPort')}
            value={form.port ?? ''} onChange={e => set('port', e.target.value)} />
          <p className="text-[11px] text-muted mt-1">{t('portsHint')} ● {t('allocatedPort')} · ○ {t('freePort')}</p>
        </div>
        {field(t('path'), 'path')}{field('Host', 'host')}{field('SNI', 'sni')}
        <div><label className={label}>{t('publicPort')}</label>
          <input className={`${input} ${fieldBolt}`} type="number" dir="ltr" placeholder={String(frontPort)}
            value={form.extra?.public_port ?? ''}
            onChange={e => setExtra('public_port', e.target.value)} /></div>
        <div><label className={label}>{t('tlsMode')}</label>
          <select className={`${input} ${fieldBolt}`} value={form.extra?.tls_mode ?? 'core'}
            onChange={e => setExtra('tls_mode', e.target.value)}>
            <option value="core">core</option><option value="proxy">proxy</option>
          </select></div>
        </>}
        {form.transport==='xhttp' && <div><label className={label}>XHTTP mode</label><select className={`${input} ${fieldBolt}`} value={form.extra?.xhttp_mode ?? 'auto'} onChange={e=>setExtra('xhttp_mode',e.target.value)}>{['auto','packet-up','stream-up','stream-one'].map(m=><option key={m}>{m}</option>)}</select><p className="text-[11px] text-muted mt-1">CDN: packet-up · Direct: stream-one/stream-up</p></div>}
        <label className="flex items-center gap-2 text-sm"><input type="checkbox"
          checked={Boolean(form.enabled)} onChange={e => set('enabled', e.target.checked)} />{t('enabled')}</label>
        {!isDomain && form.security === 'reality' && <>
          <div><label className={label}>Reality Public Key</label>
            <input className={`${input} ${fieldBolt}`} dir="ltr" value={form.extra?.reality_public_key ?? ''}
              onChange={e => setExtra('reality_public_key', e.target.value)} /></div>
          <div><label className={label}>Reality Private Key</label>
            <input className={`${input} ${fieldBolt}`} dir="ltr" value={form.extra?.reality_private_key ?? ''}
              onChange={e => setExtra('reality_private_key', e.target.value)} /></div>
          <div><label className={label}>Reality dest</label><input className={`${input} ${fieldBolt}`} dir="ltr" placeholder="www.microsoft.com:443" value={form.extra?.reality_dest ?? ''} onChange={e=>setExtra('reality_dest',e.target.value)} /></div>
          <p className="text-[11px] text-muted">کلید Reality اگر خالی باشد خودکار ساخته می‌شود.</p>
          <div><label className={label}>Reality Short ID</label>
            <input className={`${input} ${fieldBolt}`} dir="ltr" value={form.extra?.reality_short_id ?? ''}
              onChange={e => setExtra('reality_short_id', e.target.value)} /></div>
        </>}
      </div>; })()}
      {msg && <p className="text-red-300 text-sm mt-3 bg-red-500/10 border border-red-500/40 bolt-cut-sm px-3 py-2" dir="auto">{msg}</p>}
      <div className="flex gap-2 mt-4">
        <button className={`${btnPrimary} ${boltBtn} max-sm:flex-1`} disabled={busy} onClick={save}>{t('save')}</button>
        <button className={`${btnGhost} ${ghostBtn}`} onClick={() => setForm(null)}>{t('cancel')}</button>
      </div>
    </Modal>}
    {confirmDel && <Confirm message={`${t('confirm')} (${confirmDel.tag})`}
      onClose={() => setConfirmDel(null)} onOk={() => del(confirmDel)} />}
  </div>;
}
