import { useEffect, useState } from 'react';
import { api, listOf, pick } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { PROTOCOLS, protoName } from '../lib/protocols';
import { Badge, btnPrimary, Card, Empty, ErrorBox, input, label, Spinner, useFetch, errMsg } from '../lib/ui';

function ProtocolCard({ proto, onSaved }: { proto: any; onSaved: () => void }) {
  const { t } = useI18n();
  const id = String(pick(proto, 'id', 'protocol', 'name') ?? '').toLowerCase();
  const s = proto.settings ?? proto.config ?? proto;
  const [enabled, setEnabled] = useState<boolean>(proto.enabled ?? s.enabled ?? false);
  const [port, setPort] = useState(String(pick(s, 'port') ?? ''));
  const [transport, setTransport] = useState(String(pick(s, 'transport', 'network') ?? ''));
  const [security, setSecurity] = useState(String(pick(s, 'security', 'tls') ?? ''));
  const [path, setPath] = useState(String(pick(s, 'path', 'ws_path') ?? ''));
  const [host, setHost] = useState(String(pick(s, 'host', 'sni', 'server_name') ?? ''));
  const [msg, setMsg] = useState(''); const [busy, setBusy] = useState(false);
  useEffect(() => { setEnabled(proto.enabled ?? s.enabled ?? false); }, [proto]); // eslint-disable-line
  const save = async () => {
    setBusy(true); setMsg('');
    const settings: any = { enabled };
    if (port) settings.port = Number(port);
    if (transport) settings.transport = transport;
    if (security) settings.security = security;
    if (path) settings.path = path;
    if (host) settings.host = host;
    try { await api.put(`/protocols/${id}`, { enabled, settings, ...settings }); setMsg('✓ ' + t('saved')); onSaved(); }
    catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const field = (lbl: string, v: string, set: (x: string) => void, type = 'text') =>
    <div><label className={label}>{lbl}</label>
      <input className={input} type={type} value={v} onChange={e => set(e.target.value)} dir="ltr" /></div>;
  return <Card>
    <div className="flex items-center justify-between mb-4">
      <h3 className="font-black text-lg" dir="ltr">{protoName(id)}</h3>
      <Badge value={String(pick(proto, 'status', 'state') ?? (enabled ? 'enabled' : 'disabled'))} />
    </div>
    <label className="flex items-center justify-between bg-panel2 border border-line rounded-xl px-3 py-2.5 mb-3 cursor-pointer text-sm">
      {t('enabled')}
      <button type="button" role="switch" aria-checked={enabled} onClick={() => setEnabled(!enabled)}
        className={`w-11 h-6 rounded-full transition relative ${enabled ? 'bg-neon' : 'bg-zinc-700'}`}>
        <span className={`absolute top-0.5 w-5 h-5 rounded-full bg-white transition-all ${enabled ? 'start-[22px]' : 'start-0.5'}`} />
      </button>
    </label>
    <div className="grid grid-cols-2 gap-3">
      {field(t('port'), port, setPort, 'number')}
      {field(t('transport'), transport, setTransport)}
      {field(t('security'), security, setSecurity)}
      {field(t('path'), path, setPath)}
      <div className="col-span-2">{field(t('host'), host, setHost)}</div>
    </div>
    <div className="flex items-center gap-3 mt-4">
      <button className={btnPrimary} onClick={save} disabled={busy}>{busy ? '…' : t('saveProtocol')}</button>
      {msg && <span className="text-xs text-muted">{msg}</span>}
    </div>
  </Card>;
}

export default function Protocols() {
  const { data, error, loading, reload } = useFetch(async () => listOf(await api.get('/protocols')));
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  // Always show the 7 known protocols; merge API state over placeholders so
  // a protocol missing from the API is visible (disabled) rather than hidden.
  const byId = new Map((data ?? []).map((p: any) => [String(pick(p, 'id', 'protocol', 'name') ?? '').toLowerCase(), p]));
  const merged = PROTOCOLS.map(p => byId.get(p.id) ?? { id: p.id, enabled: false, status: 'disabled' });
  const extras = (data ?? []).filter((p: any) => !PROTOCOLS.some(k => k.id === String(pick(p, 'id', 'protocol', 'name') ?? '').toLowerCase()));
  return <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
    {[...merged, ...extras].map((p: any, i: number) => <ProtocolCard key={pick(p, 'id', 'protocol', 'name') ?? i} proto={p} onSaved={reload} />)}
    {(data ?? []).length === 0 && <div className="md:col-span-2 xl:col-span-3"><Empty /></div>}
  </div>;
}
