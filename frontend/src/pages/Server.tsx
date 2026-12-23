import { useState } from 'react';
import { api, unwrap, listOf, pick, num, fmtBytes, fmtDate, fmtRate, fmtUptime } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnGhost, Card, Empty, ErrorBox, input, Progress, ResourceChart, Spinner, useFetch } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const ghostBtn = 'bolt-cut-sm hover:border-accent/60 hover:text-accentText hover:bg-accent/10 hover:shadow-ice active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const headBolt = 'flex items-center gap-2.5 font-extrabold tracking-tight text-text before:h-5 before:w-[3px] before:shrink-0 before:bg-gradient-to-b before:from-primary before:to-accent before:[clip-path:polygon(0_0,100%_0,100%_65%,0_100%)] before:content-[\'\']';
const fieldBolt = 'bolt-cut-sm bg-ink/70 hover:border-accent/50 focus:!border-accent';

export default function Server() {
  const { t, locale } = useI18n();
  const [lines, setLines] = useState(200);
  const [logQ, setLogQ] = useState('');
  const [logLevel, setLogLevel] = useState('');
  const [logProtocol, setLogProtocol] = useState('');
  const [logUser, setLogUser] = useState('');
  const [logService, setLogService] = useState('');
  const [applied, setApplied] = useState({ q: '', level: '', protocol: '', user: '', service: '' });
  const applyLogs = () => setApplied({
    q: logQ.trim(), level: logLevel, protocol: logProtocol.trim(),
    user: logUser.trim(), service: logService.trim(),
  });
  const server = useFetch(async () => unwrap(await api.get('/server')));
  const health = useFetch(async () => unwrap(await api.get('/server/health')));
  const history = useFetch(async () => {
    try { return listOf(unwrap(await api.get('/server/resources/history?hours=24'))); }
    catch { return []; }
  });
  // Structured application log (INFO/WARN/ERROR/CRITICAL) with
  // protocol/user/service filters.
  const logs = useFetch(async () => {
    const q = new URLSearchParams({ limit: String(lines) });
    if (applied.q) q.set('q', applied.q);
    if (applied.level) q.set('level', applied.level);
    if (applied.protocol) q.set('protocol', applied.protocol);
    if (applied.user) q.set('user', applied.user);
    if (applied.service) q.set('service', applied.service);
    const d = unwrap(await api.get(`/logs?${q}`));
    const arr = listOf(d);
    return arr.map((l: any) => {
      const when = l.created_at ? new Date(l.created_at * 1000).toISOString() : '';
      const dims = [l.service, l.protocol, l.username].filter(Boolean).join('/');
      return `${when} ${l.level ?? ''} [${dims}] ${l.event ?? ''} ${l.message ?? ''}${l.detail ? ` — ${l.detail}` : ''}`;
    }).join('\n');
  }, [lines, applied]);

  const d = server.data ?? {};
  const sys = d.system ?? d.resources ?? d;
  const services = listOf(d.services ?? d.protocol_status ?? []);
  const pctOf = (used: any, total: any, direct: any) => {
    const dd = num(direct); if (dd !== null) return dd <= 1 && dd > 0 ? dd * 100 : dd;
    const u = num(used), tt = num(total); return u !== null && tt ? (u / tt) * 100 : null;
  };
  const resources: [string, number | null, string][] = [
    [t('cpu'), pctOf(null, null, pick(sys, 'cpu_percent', 'cpu_usage', 'cpu')), ''],
    [t('ram'), pctOf(pick(sys, 'memory_used_bytes', 'ram_used_bytes'), pick(sys, 'memory_total_bytes', 'ram_total_bytes'), pick(sys, 'memory_percent', 'ram_percent')),
      `${fmtBytes(pick(sys, 'memory_used_bytes', 'ram_used_bytes'), locale)} / ${fmtBytes(pick(sys, 'memory_total_bytes', 'ram_total_bytes'), locale)}`],
    [t('disk'), pctOf(pick(sys, 'disk_used_bytes'), pick(sys, 'disk_total_bytes'), pick(sys, 'disk_percent')),
      `${fmtBytes(pick(sys, 'disk_used_bytes'), locale)} / ${fmtBytes(pick(sys, 'disk_total_bytes'), locale)}`],
  ];
  const healthStatus = health.data ? String(pick(health.data, 'status', 'health') ?? (health.data.ok ? 'healthy' : 'unknown')) : null;
  const info: [string, any][] = [
    [t('hostname'), pick(sys, 'hostname', 'host', 'name')],
    [t('version'), pick(d, 'version') ?? pick(sys, 'version', 'os', 'kernel')],
    [t('uptime'), fmtUptime(pick(sys, 'uptime_seconds', 'uptime'))],
    [t('network'), pick(sys, 'rx_bytes') !== undefined
      ? `↓ ${fmtBytes(sys.rx_bytes, locale)} · ↑ ${fmtBytes(sys.tx_bytes, locale)}` : undefined],
    [t('networkRate'), `↓ ${fmtRate(pick(d.network ?? sys, 'rx_rate_bytes_per_sec'), locale)} · ↑ ${fmtRate(pick(d.network ?? sys, 'tx_rate_bytes_per_sec'), locale)}`],
  ];
  const tls = d.tls ?? sys.tls;
  return <div className="space-y-4 sm:space-y-5">
    <div className="grid lg:grid-cols-2 gap-4">
      <Card className={cardBolt}>
        <div className="flex items-center justify-between mb-4"><h3 className={`${headBolt}`}>{t('server')}</h3>
          <button className={`${btnGhost} ${ghostBtn}`} onClick={() => { server.reload(); health.reload(); logs.reload(); }}>↻ {t('refresh')}</button></div>
        {server.loading ? <Spinner /> : server.error ? <ErrorBox error={server.error} onRetry={server.reload} /> : <>
          <div className="space-y-3">{resources.map(([name, p, sub]) =>
            <div key={name}><div className="flex justify-between text-sm mb-1"><span className="text-muted">{name}</span>
              {sub && <span className="text-xs text-muted" dir="ltr">{sub}</span>}</div><Progress percent={p} /></div>)}</div>
          <dl className="mt-5 space-y-2 text-sm">{info.filter(([, v]) => v !== undefined && v !== null && v !== '—').map(([k, v]) =>
            <div key={k} className="flex justify-between gap-3 border-b border-lineSoft/70 pb-2 last:border-0 last:pb-0"><dt className="text-muted">{k}</dt><dd className="font-medium break-all" dir="auto">{String(v)}</dd></div>)}</dl>
        </>}
      </Card>
      <Card className={cardBolt}>
        <h3 className={`${headBolt} mb-3`}>{t('health')} & {t('services')}</h3>
        {health.loading ? <Spinner /> : health.error ? <ErrorBox error={health.error} onRetry={health.reload} />
          : <div className="flex items-center gap-2 mb-4 text-sm">{t('health')}: {healthStatus && <Badge value={healthStatus} />}</div>}
        {services.length === 0 && !server.loading ? <Empty /> :
          <ul className="space-y-2">{services.map((s: any, i: number) =>
            <li key={i} className="flex items-center justify-between bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut px-3 py-2.5 text-sm">
              <span dir="ltr" className="font-medium">{pick(s, 'name', 'protocol', 'id') ?? '—'}</span>
              <span className="flex items-center gap-2">
                {pick(s, 'port') !== undefined && <span className="text-xs text-muted" dir="ltr">:{s.port}</span>}
                <Badge value={String(pick(s, 'status', 'state') ?? (s.enabled ? 'active' : 'unknown'))} />
              </span></li>)}</ul>}
        {health.data && Array.isArray(health.data.checks) && <ul className="mt-3 space-y-2 text-sm">
          {health.data.checks.map((c: any, i: number) =>
            <li key={i} className="flex justify-between gap-2"><span dir="ltr">{pick(c, 'name', 'check') ?? i}</span>
              <Badge value={String(pick(c, 'status') ?? (c.ok ? 'healthy' : 'unhealthy'))} /></li>)}</ul>}
      </Card>
    </div>
    <div className="grid lg:grid-cols-5 gap-4">
      <Card className={`${cardBolt} lg:col-span-3`}>
        <div className="flex items-center justify-between mb-3">
          <h3 className={`${headBolt}`}>{t('resourceHistory')}</h3>
          <button className={`${btnGhost} ${ghostBtn}`} onClick={history.reload}>↻ {t('refresh')}</button>
        </div>
        {history.loading ? <Spinner /> : <ResourceChart rows={history.data ?? []} />}
      </Card>
      <Card className={`${cardBolt} lg:col-span-2`}><h3 className={`${headBolt} mb-3`}>{t('tlsCert')}</h3>
        {tls ? <div className="space-y-2 text-sm">
          <div className="flex justify-between gap-3"><span className="text-muted">{t('status')}</span>
            <Badge value={String(tls.status ?? 'unknown')} /></div>
          {tls.days_left !== null && tls.days_left !== undefined &&
            <div className="flex justify-between gap-3"><span className="text-muted">{t('tlsDaysLeft')}</span>
              <span className="font-medium tabular-nums">{Number(tls.days_left).toLocaleString(locale)}</span></div>}
          {tls.expires_at &&
            <div className="flex justify-between gap-3"><span className="text-muted">{t('expiry')}</span>
              <span className="font-medium">{fmtDate(tls.expires_at, locale)}</span></div>}
          {tls.path && <p className="text-xs text-muted break-all" dir="ltr">{String(tls.path)}</p>}
          {tls.reason && <p className="text-xs text-muted" dir="auto">{String(tls.reason)}</p>}
        </div> : <Empty />}
      </Card>
    </div>
    <Card className={cardBolt}>
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <h3 className={`${headBolt}`}>{t('logs')}</h3>
        <div className="flex flex-wrap items-center gap-2">
          <input className={`${input} ${fieldBolt} !w-full sm:!w-44 !py-1.5`} placeholder={t('logSearch')}
            value={logQ} onChange={e => setLogQ(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') applyLogs(); }} />
          <select className={`${input} ${fieldBolt} !w-auto !py-1.5`} value={logLevel}
            onChange={e => setLogLevel(e.target.value)} aria-label={t('logLevel')}>
            <option value="">{t('logLevel')}: {t('all')}</option>
            {['INFO', 'WARN', 'ERROR', 'CRITICAL'].map(l =>
              <option key={l} value={l}>{l}</option>)}
          </select>
          <input className={`${input} ${fieldBolt} !w-32 !py-1.5`} placeholder={t('logProtocol')}
            value={logProtocol} onChange={e => setLogProtocol(e.target.value)} dir="ltr"
            onKeyDown={e => { if (e.key === 'Enter') applyLogs(); }} />
          <input className={`${input} ${fieldBolt} !w-32 !py-1.5`} placeholder={t('logUser')}
            value={logUser} onChange={e => setLogUser(e.target.value)} dir="ltr"
            onKeyDown={e => { if (e.key === 'Enter') applyLogs(); }} />
          <input className={`${input} ${fieldBolt} !w-32 !py-1.5`} placeholder={t('logService')}
            value={logService} onChange={e => setLogService(e.target.value)} dir="ltr"
            onKeyDown={e => { if (e.key === 'Enter') applyLogs(); }} />
          <button className={`${btnGhost} ${ghostBtn}`} onClick={applyLogs}>{t('search')}</button>
          <select className={`${input} ${fieldBolt} !w-auto !py-1.5`} value={lines} onChange={e => setLines(Number(e.target.value))}>
            {[50, 100, 200, 500, 1000].map(n => <option key={n} value={n}>{n}</option>)}
          </select>
          <button className={`${btnGhost} ${ghostBtn}`} onClick={logs.reload}>↻ {t('refresh')}</button>
        </div>
      </div>
      {logs.loading ? <Spinner /> : logs.error ? <ErrorBox error={logs.error} onRetry={logs.reload} />
        : logs.data ? <pre dir="ltr" className="bg-ink/80 storm-lines border border-lineSoft bolt-cut p-3.5 text-xs leading-relaxed overflow-auto max-h-[480px] whitespace-pre-wrap break-all text-accentText">{logs.data}</pre>
        : <Empty />}
    </Card>
  </div>;
}
