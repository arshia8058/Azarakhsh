import { useEffect, useState } from 'react';
import { api, listOf } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, btnPrimary, Card, Confirm, Empty, ErrorBox, input, label, Modal, Spinner, useFetch, errMsg } from '../lib/ui';

const PROTOCOLS = ['vless', 'vmess', 'trojan', 'shadowsocks'];
const TRANSPORTS = ['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp'];
const SECURITIES = ['none', 'tls', 'reality'];
const blank: any = { tag: '', name: '', protocol: 'vless', transport: 'ws', security: 'tls', port: 443, path: '', host: '', sni: '', enabled: true, extra: {} };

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
  const set = (k: string, v: any) => setForm((f: any) => ({ ...f, [k]: v }));
  const setExtra = (k: string, v: string) => setForm((f: any) => ({ ...f, extra: { ...(f.extra ?? {}), [k]: v } }));
  const save = async () => {
    setBusy(true); setMsg('');
    const extra = { ...(form.extra ?? {}) };
    if (extra.public_port === '' || extra.public_port == null) delete extra.public_port;
    else extra.public_port = Number(extra.public_port);
    const body = { ...form, port: Number(form.port), extra };
    try {
      if (form.id) await api.put(`/inbounds/${form.id}`, body);
      else await api.post('/inbounds', body);
      setForm(null); reload();
    } catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const toggle = async (ib: any) => { await api.put(`/inbounds/${ib.id}`, { enabled: !ib.enabled }); reload(); };
  const del = async (ib: any) => { await api.del(`/inbounds/${ib.id}`); reload(); };
  const field = (lbl: string, k: string, type = 'text') => <div><label className={label}>{lbl}</label>
    <input className={input} type={type} value={form[k] ?? ''} onChange={e => set(k, e.target.value)} dir="ltr" /></div>;
  const select = (lbl: string, k: string, opts: string[]) => <div><label className={label}>{lbl}</label>
    <select className={input} value={form[k]} onChange={e => set(k, e.target.value)}>
      {opts.map(o => <option key={o} value={o}>{o}</option>)}</select></div>;
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  return <div className="space-y-4">
    <div className="flex gap-2">
      <button className={btnPrimary} onClick={() => setForm({ ...blank })}>+ {t('inbounds')}</button>
    </div>
    <Card>{items.length === 0 ? <Empty /> :
      <div className="overflow-x-auto"><table className="w-full text-sm">
        <thead><tr className="text-muted text-xs">
          <th className="text-start p-2">Tag</th><th className="text-start p-2">{t('protocol')}</th>
          <th className="text-start p-2">{t('transport')}</th><th className="text-start p-2">{t('security')}</th>
          <th className="text-start p-2">{t('port')}</th><th className="text-start p-2">{t('status')}</th>
          <th className="text-start p-2">{t('actions')}</th></tr></thead>
        <tbody>{items.map((ib: any) => <tr key={ib.id} className="border-t border-line">
          <td className="p-2 font-mono" dir="ltr">{ib.tag}</td>
          <td className="p-2">{ib.protocol}</td><td className="p-2">{ib.transport}</td>
          <td className="p-2">{ib.security}</td><td className="p-2">{ib.port}</td>
          <td className="p-2"><Badge value={ib.enabled ? 'enabled' : 'disabled'} /></td>
          <td className="p-2"><div className="flex gap-1.5">
            <button className={btnGhost} onClick={() => setForm({ ...ib })}>{t('edit')}</button>
            <button className={btnGhost} onClick={() => toggle(ib)}>{ib.enabled ? t('disable') : t('enable')}</button>
            <button className={btnDanger} onClick={() => setConfirmDel(ib)}>{t('del')}</button>
          </div></td></tr>)}</tbody>
      </table></div>}
    </Card>
    {form && <Modal title={t('inbounds')} onClose={() => setForm(null)}>
      <div className="grid sm:grid-cols-2 gap-3">
        {field('Tag', 'tag')}{field(t('name'), 'name')}
        {select(t('protocol'), 'protocol', PROTOCOLS)}
        {select(t('transport'), 'transport', TRANSPORTS)}
        {select(t('security'), 'security', SECURITIES)}
        <div className="sm:col-span-2"><label className={label}>{t('openPorts')}</label>
          {ports.length > 0 && <div className="flex flex-wrap gap-2 mb-2">{ports.map((p: any) =>
            <button type="button" key={p.port} title={p.source === 'allocated' ? t('allocatedPort') : t('freePort')}
              className={`border rounded-md px-2.5 py-1.5 text-xs cursor-pointer transition ${Number(form.port) === p.port ? 'border-primary/60 text-primaryText bg-primary/10' : 'border-line text-muted'}`}
              onClick={() => set('port', p.port)}>
              <span dir="ltr">{p.port}</span>{' '}
              <span className="opacity-70">{p.source === 'allocated' ? '●' : '○'}</span>
            </button>)}</div>}
          <input className={input} type="number" dir="ltr" placeholder={t('customPort')}
            value={form.port ?? ''} onChange={e => set('port', e.target.value)} />
          <p className="text-[11px] text-muted mt-1">{t('portsHint')} ● {t('allocatedPort')} · ○ {t('freePort')}</p>
        </div>
        {field(t('path'), 'path')}{field('Host', 'host')}{field('SNI', 'sni')}
        <div><label className={label}>{t('publicPort')}</label>
          <input className={input} type="number" dir="ltr" placeholder="443"
            value={form.extra?.public_port ?? ''}
            onChange={e => setExtra('public_port', e.target.value)} /></div>
        <div><label className={label}>{t('tlsMode')}</label>
          <select className={input} value={form.extra?.tls_mode ?? 'core'}
            onChange={e => setExtra('tls_mode', e.target.value)}>
            <option value="core">core</option><option value="proxy">proxy</option>
          </select></div>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox"
          checked={Boolean(form.enabled)} onChange={e => set('enabled', e.target.checked)} />{t('enabled')}</label>
        {form.security === 'reality' && <>
          <div><label className={label}>Reality Public Key</label>
            <input className={input} dir="ltr" value={form.extra?.reality_public_key ?? ''}
              onChange={e => setExtra('reality_public_key', e.target.value)} /></div>
          <div><label className={label}>Reality Private Key</label>
            <input className={input} dir="ltr" value={form.extra?.reality_private_key ?? ''}
              onChange={e => setExtra('reality_private_key', e.target.value)} /></div>
          <div><label className={label}>Reality Short ID</label>
            <input className={input} dir="ltr" value={form.extra?.reality_short_id ?? ''}
              onChange={e => setExtra('reality_short_id', e.target.value)} /></div>
        </>}
      </div>
      {msg && <p className="text-red-300 text-sm mt-3">{msg}</p>}
      <div className="flex gap-2 mt-4">
        <button className={btnPrimary} disabled={busy} onClick={save}>{t('save')}</button>
        <button className={btnGhost} onClick={() => setForm(null)}>{t('cancel')}</button>
      </div>
    </Modal>}
    {confirmDel && <Confirm message={`${t('confirm')} (${confirmDel.tag})`}
      onClose={() => setConfirmDel(null)} onOk={() => del(confirmDel)} />}
  </div>;
}
