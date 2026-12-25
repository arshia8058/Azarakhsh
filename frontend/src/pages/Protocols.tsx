import { useEffect, useState } from 'react';
import { api, listOf, pick } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { PROTOCOLS, protoName } from '../lib/protocols';
import { Badge, btnPrimary, Card, Empty, ErrorBox, input, label, Spinner, useFetch, errMsg } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const boltBtn = 'bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const fieldBolt = 'bolt-cut-sm bg-ink/70 hover:border-accent/50 focus:!border-accent';

function ProtocolCard({ proto, health, onSaved }: { proto: any; health?: any; onSaved: () => void }) {
  const { t } = useI18n();
  const id = String(pick(proto, 'id', 'protocol', 'name') ?? '').toLowerCase();
  const s = proto.settings ?? proto.config ?? proto;
  const [enabled, setEnabled] = useState<boolean>(proto.enabled ?? s.enabled ?? false);
  const [port, setPort] = useState(String(pick(s, 'port') ?? ''));
  const [transport, setTransport] = useState(String(pick(s, 'transport', 'network') ?? ''));
  const [security, setSecurity] = useState(String(pick(s, 'security', 'tls') ?? ''));
  const [path, setPath] = useState(String(pick(s, 'path', 'ws_path') ?? ''));
  const [host, setHost] = useState(String(pick(s, 'host', 'server_name') ?? ''));
  const [sni, setSni] = useState(String(pick(s, 'sni') ?? ''));
  const [insecure, setInsecure] = useState<boolean>(Boolean(s.insecure));
  const [pinnedCa256, setPinnedCa256] = useState(String(pick(s, 'pinned_ca256', 'pinnedCA256') ?? ''));
  const [obfsPassword, setObfsPassword] = useState(String(pick(s, 'obfs_password') ?? ''));
  const [wgWs, setWgWs] = useState<boolean>(Boolean(s.wg_ws));
  const [awg, setAwg] = useState<boolean>(Boolean(s.awg_enabled));
  const [awgPort, setAwgPort] = useState(String(s.awg_port ?? ''));
  const [mtDirectSni, setMtDirectSni] = useState(String(pick(s, 'mtproto_direct_sni') ?? ''));
  const [mtDirectPort, setMtDirectPort] = useState(String(s.mtproto_direct_port ?? '10005'));
  const [mtPoolSize, setMtPoolSize] = useState(String(s.mtproto_middle_pool_size ?? '0'));
  const [httpmaskMode, setHttpmaskMode] = useState(String(pick(s, 'httpmask_mode') ?? 'legacy'));
  const [sudokuVerified, setSudokuVerified] = useState<boolean>(Boolean(s.sudoku_verified));
  const [sudokuPacked, setSudokuPacked] = useState<boolean>(s.sudoku_packed_downlink !== false);
  const [hy2Verified, setHy2Verified] = useState<boolean>(Boolean(s.hysteria2_verified));
  const [upMbps, setUpMbps] = useState(String(s.up_mbps ?? 0));
  const [downMbps, setDownMbps] = useState(String(s.down_mbps ?? 0));
  const [certPath, setCertPath] = useState(String(pick(s, 'cert_path') ?? ''));
  const [keyPath, setKeyPath] = useState(String(pick(s, 'key_path') ?? ''));
  const [msg, setMsg] = useState(''); const [busy, setBusy] = useState(false);
  useEffect(() => { setEnabled(proto.enabled ?? s.enabled ?? false); }, [proto]); // eslint-disable-line
  const save = async () => {
    setBusy(true); setMsg('');
    const settings: any = { enabled };
    if (port) settings.port = Number(port);
    // Hysteria2 is UDP+TLS only: transport/security/path are not
    // sent (fields hidden below), so stale values cannot break it.
    if (id !== 'hysteria2') {
      if (transport) settings.transport = transport;
      if (security) settings.security = security;
      if (path) settings.path = path;
    }
    if (host) settings.host = host;
    if (id === 'hysteria2') { settings.sni = sni; settings.insecure = insecure; settings.pinned_ca256 = pinnedCa256.trim(); settings.obfs_password = obfsPassword.trim(); settings.up_mbps = Number(upMbps || 0); settings.down_mbps = Number(downMbps || 0); settings.cert_path = certPath.trim(); settings.key_path = keyPath.trim(); settings.hysteria2_verified = hy2Verified; }
    if (id === 'wireguard') { settings.wg_ws = wgWs; settings.awg_enabled = awg; if (awgPort) settings.awg_port = Number(awgPort); }
    if (id === 'mtproto') { settings.sni = sni.trim(); settings.mtproto_direct_sni = mtDirectSni.trim(); if (mtDirectPort) settings.mtproto_direct_port = Number(mtDirectPort); settings.mtproto_middle_pool_size = Number(mtPoolSize || 0); }
    if (id === 'sudoku') { settings.httpmask_mode = httpmaskMode; settings.sudoku_verified = sudokuVerified; settings.sudoku_packed_downlink = sudokuPacked; }
    try { await api.put(`/protocols/${id}`, { enabled, settings, ...settings }); setMsg('✓ ' + t('saved')); onSaved(); }
    catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); }
  };
  const field = (lbl: string, v: string, set: (x: string) => void, type = 'text') =>
    <div><label className={label}>{lbl}</label>
      <input className={`${input} ${fieldBolt}`} type={type} value={v} onChange={e => set(e.target.value)} dir="ltr" /></div>;
  return <Card className={cardBolt}>
    <div className="flex items-center justify-between gap-3 mb-4">
      <h3 className="flex items-center gap-2.5 font-extrabold text-lg tracking-tight" dir="ltr">
        <span aria-hidden className={`grid h-9 w-9 shrink-0 place-items-center text-sm ${enabled ? 'bg-bolt text-ink shadow-glow' : 'bg-panel2 text-faint border border-lineSoft'} bolt-cut-sm`}>⚡</span>
        {protoName(id)}</h3>
      <Badge value={String(pick(proto, 'status', 'state') ?? (enabled ? 'enabled' : 'disabled'))} />
    </div>
    <label className="flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 mb-3 cursor-pointer text-sm">
      {t('enabled')}
      <button type="button" role="switch" aria-checked={enabled} onClick={() => setEnabled(!enabled)}
        className={`w-11 h-6 shrink-0 bolt-cut-sm transition relative ${enabled ? 'bg-bolt shadow-glow' : 'bg-line'}`}>
        <span className={`absolute top-0.5 w-5 h-5 bolt-cut-sm bg-text shadow transition-all ${enabled ? 'start-[22px]' : 'start-0.5'}`} />
      </button>
    </label>
    <div className="grid grid-cols-2 gap-3">
      {field(t('port'), port, setPort, 'number')}
      {id !== 'sudoku' && id !== 'hysteria2' && <>
      {field(t('transport'), transport, setTransport)}
      {field(t('security'), security, setSecurity)}
      {field(t('path'), path, setPath)}</>}
      {id !== 'sudoku' && <div className="col-span-2">{field(t('host'), host, setHost)}</div>}
      {id === 'hysteria2' && <>
        <div className="col-span-2">{field(t('sni'), sni, setSni)}</div>
        <div className="col-span-2">{field(t('pinnedCa256'), pinnedCa256, setPinnedCa256)}</div>
        <div className="col-span-2">{field(t('obfsPassword'), obfsPassword, setObfsPassword)}</div>
        {field(t('hy2Up'), upMbps, setUpMbps, 'number')}
        {field(t('hy2Down'), downMbps, setDownMbps, 'number')}
        <div className="col-span-2">{field(t('hy2CertPath'), certPath, setCertPath)}</div>
        <div className="col-span-2">{field(t('hy2KeyPath'), keyPath, setKeyPath)}</div>
        <label className="col-span-2 flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 cursor-pointer text-sm">
          {t('hy2Verified')}
          <button type="button" role="switch" aria-checked={hy2Verified} onClick={() => setHy2Verified(!hy2Verified)}
            className={`w-11 h-6 shrink-0 bolt-cut-sm transition relative ${hy2Verified ? 'bg-bolt shadow-glow' : 'bg-line'}`}>
            <span className={`absolute top-0.5 w-5 h-5 bolt-cut-sm bg-text shadow transition-all ${hy2Verified ? 'start-[22px]' : 'start-0.5'}`} />
          </button>
        </label>
        <p className="col-span-2 text-xs text-warning">{t('hy2Experimental')}</p>
        <label className="col-span-2 flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 cursor-pointer text-sm">
          {t('insecure')}
          <button type="button" role="switch" aria-checked={insecure} onClick={() => setInsecure(!insecure)}
            className={`w-11 h-6 shrink-0 bolt-cut-sm transition relative ${insecure ? 'bg-bolt shadow-glow' : 'bg-line'}`}>
            <span className={`absolute top-0.5 w-5 h-5 bolt-cut-sm bg-text shadow transition-all ${insecure ? 'start-[22px]' : 'start-0.5'}`} />
          </button>
        </label>
      </>}
      {id === 'mtproto' && <>
        <div className="col-span-2">{field(t('mtSni'), sni, setSni)}</div>
        <div className="col-span-2">{field(t('mtDirectSni'), mtDirectSni, setMtDirectSni)}</div>
        {field(t('mtDirectPort'), mtDirectPort, setMtDirectPort, 'number')}
        {field(t('mtPoolSize'), mtPoolSize, setMtPoolSize, 'number')}
        <p className="col-span-2 text-xs text-muted">{t('mtSplitHint')}</p>
        <p className="col-span-2 text-xs text-muted">{t('sponsorSection')}: {t('sponsorHint')}</p>
      </>}
      {id === 'sudoku' && <>
        <div><label className={label}>{t('sudokuHttpmask')}</label>
          <select className={`${input} ${fieldBolt}`} value={httpmaskMode} onChange={e => setHttpmaskMode(e.target.value)} dir="ltr">
            {['legacy','stream','poll','ws','auto','off'].map(m =>
              <option key={m} value={m}>{m}</option>)}
          </select></div>
        <label className="flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 cursor-pointer text-sm">
          {t('sudokuVerified')}
          <button type="button" role="switch" aria-checked={sudokuVerified} onClick={() => setSudokuVerified(!sudokuVerified)}
            className={`w-11 h-6 shrink-0 bolt-cut-sm transition relative ${sudokuVerified ? 'bg-bolt shadow-glow' : 'bg-line'}`}>
            <span className={`absolute top-0.5 w-5 h-5 bolt-cut-sm bg-text shadow transition-all ${sudokuVerified ? 'start-[22px]' : 'start-0.5'}`} />
          </button>
        </label>
        <label className="col-span-2 flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 cursor-pointer text-sm">
          {t('sudokuPacked')}
          <button type="button" role="switch" aria-checked={sudokuPacked} onClick={() => setSudokuPacked(!sudokuPacked)}
            className={`w-11 h-6 shrink-0 bolt-cut-sm transition relative ${sudokuPacked ? 'bg-bolt shadow-glow' : 'bg-line'}`}>
            <span className={`absolute top-0.5 w-5 h-5 bolt-cut-sm bg-text shadow transition-all ${sudokuPacked ? 'start-[22px]' : 'start-0.5'}`} />
          </button>
        </label>
        <p className="col-span-2 text-xs text-warning">{t('sudokuExperimental')}</p>
        <p className="col-span-2 text-xs text-muted">{t('sudokuNotCounted')}</p>
      </>}
      {id === 'wireguard' && <>
      <label className="col-span-2 flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 cursor-pointer text-sm">
        {t('awg')}
        <button type="button" role="switch" aria-checked={awg} onClick={() => setAwg(!awg)}
          className={`w-11 h-6 shrink-0 bolt-cut-sm transition relative ${awg ? 'bg-bolt shadow-glow' : 'bg-line'}`}>
          <span className={`absolute top-0.5 w-5 h-5 bolt-cut-sm bg-text shadow transition-all ${awg ? 'start-[22px]' : 'start-0.5'}`} />
        </button>
      </label>
      {awg && field(t('awgPort'), awgPort, setAwgPort, 'number')}
      <label className="col-span-2 flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 cursor-pointer text-sm">
        {t('wgWs')}
        <button type="button" role="switch" aria-checked={wgWs} onClick={() => setWgWs(!wgWs)}
          className={`w-11 h-6 shrink-0 bolt-cut-sm transition relative ${wgWs ? 'bg-bolt shadow-glow' : 'bg-line'}`}>
          <span className={`absolute top-0.5 w-5 h-5 bolt-cut-sm bg-text shadow transition-all ${wgWs ? 'start-[22px]' : 'start-0.5'}`} />
        </button>
      </label></>}
    </div>
    {health && <p className="text-xs text-muted mt-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 bg-ink/50 border border-lineSoft bolt-cut-sm px-3 py-2">
      <Badge value={String(health.status ?? 'unknown')} />
      {health.latency_ms != null && <span dir="ltr">{health.latency_ms} ms</span>}
      <span dir="ltr">{health.test_type}</span>
      {health.error && <span dir="ltr">{health.error}</span>}
    </p>}
    <div className="flex items-center gap-3 mt-4">
      <button className={`${btnPrimary} ${boltBtn} max-sm:flex-1`} onClick={save} disabled={busy}>{busy ? '…' : t('saveProtocol')}</button>
      {msg && <span className="text-xs text-muted break-words" dir="auto">{msg}</span>}
    </div>
  </Card>;
}

export default function Protocols() {
  const { t } = useI18n();
  const { data, error, loading, reload } = useFetch(async () => listOf(await api.get('/protocols')));
  const [health, setHealth] = useState<Record<string, any>>({});
  const [checking, setChecking] = useState(false);
  const runHealth = async () => {
    setChecking(true);
    try {
      const r: any = await api.get('/server/health-check');
      const map: Record<string, any> = {};
      for (const item of r?.items ?? []) map[String(item.protocol)] = item;
      setHealth(map);
    } catch { /* keep previous results */ } finally { setChecking(false); }
  };
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  // Always show the known protocols; merge API state over placeholders so
  // a protocol missing from the API is visible (disabled) rather than hidden.
  const byId = new Map((data ?? []).map((p: any) => [String(pick(p, 'id', 'protocol', 'name') ?? '').toLowerCase(), p]));
  const merged = PROTOCOLS.map(p => byId.get(p.id) ?? { id: p.id, enabled: false, status: 'disabled' });
  const extras = (data ?? []).filter((p: any) => !PROTOCOLS.some(k => k.id === String(pick(p, 'id', 'protocol', 'name') ?? '').toLowerCase()));
  return <div className="space-y-4 sm:space-y-5">
    <div className="flex items-center gap-3">
      <button className={`${btnPrimary} ${boltBtn} max-sm:w-full`} onClick={runHealth} disabled={checking}>
        {checking ? '…' : t('healthCheck')}</button>
      {Object.keys(health).length > 0 &&
        <span className="text-xs text-muted">{t('latency')}: TCP connect</span>}
    </div>
    <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4 sm:gap-5">
      {[...merged, ...extras].map((p: any, i: number) => {
        const pid = String(pick(p, 'id', 'protocol', 'name') ?? '').toLowerCase();
        return <ProtocolCard key={pid || i} proto={p} health={health[pid]} onSaved={reload} />;
      })}
      {(data ?? []).length === 0 && <div className="md:col-span-2 xl:col-span-3"><Empty /></div>}
    </div>
  </div>;
}
