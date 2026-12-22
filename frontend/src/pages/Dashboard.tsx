import { api, unwrap, listOf, pick, num, fmtBytes, fmtDate, fmtRate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, Card, Empty, ErrorBox, FreshnessBanner, Progress, ResourceChart, Spinner, useFetch } from '../lib/ui';

function Stat({ title, value, sub }: { title: string; value: string; sub?: string }) {
  return <Card><p className="text-muted text-[12.5px] font-semibold">{title}</p>
    <p className="text-[23px] font-extrabold mt-1 leading-snug tabular-nums" dir="auto">{value}</p>
    {sub && <p className="text-xs text-muted mt-1">{sub}</p>}</Card>;
}
function pct(used: any, total: any, direct: any): number | null {
  const d = num(direct); if (d !== null) return d <= 1 && d > 0 ? d * 100 : d;
  const u = num(used), tt = num(total);
  return u !== null && tt ? (u / tt) * 100 : null;
}
function Chart({ rows }: { rows: any[] }) {
  const { locale } = useI18n();
  const pts = rows.map(r => ({
    label: String(pick(r, 'date', 'day', 'label') ?? ''),
    value: (num(pick(r, 'bytes', 'total_bytes', 'traffic_bytes')) ??
      ((num(pick(r, 'download_bytes', 'download')) ?? 0) + (num(pick(r, 'upload_bytes', 'upload')) ?? 0))),
  }));
  if (!pts.length) return <Empty />;
  const max = Math.max(...pts.map(p => p.value), 1);
  const W = 720, H = 200, pad = 8;
  const step = pts.length > 1 ? (W - pad * 2) / (pts.length - 1) : 0;
  const coords = pts.map((p, i) => [pad + i * step, H - 24 - (p.value / max) * (H - 44)] as const);
  const line = coords.map(c => c.join(',')).join(' ');
  return <div dir="ltr">
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-48" role="img">
      <polygon points={`${pad},${H - 24} ${line} ${W - pad},${H - 24}`} fill="rgba(49,130,206,.12)" />
      <polyline points={line} fill="none" stroke="#3182ce" strokeWidth="2.5" strokeLinejoin="round" />
      {coords.map(([x, y], i) => <circle key={i} cx={x} cy={y} r="3" fill="#1f2531" stroke="#3182ce" strokeWidth="2">
        <title>{pts[i].label}: {fmtBytes(pts[i].value, locale)}</title></circle>)}
    </svg>
    <div className="flex justify-between text-[11px] text-muted" dir="ltr">
      <span>{pts[0].label}</span><span>{fmtBytes(max, locale)}</span><span>{pts[pts.length - 1].label}</span>
    </div>
  </div>;
}

export default function Dashboard() {
  const { t, locale } = useI18n();
  const { data, error, loading, reload } = useFetch(async () => unwrap(await api.get('/dashboard')), [], 30000);
  const history = useFetch(async () => {
    try { return listOf(unwrap(await api.get('/server/resources/history?hours=24'))); }
    catch { return []; }
  });
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const d = data ?? {};
  const users = d.users ?? d.user_stats ?? d;
  const traffic = d.traffic ?? {};
  const sys = d.system ?? d.server ?? d.resources ?? {};
  const used = pick(traffic, 'used_bytes', 'used', 'total_used_bytes') ?? pick(d, 'traffic_used_bytes');
  const limit = pick(traffic, 'limit_bytes', 'total_bytes', 'quota_bytes');
  const remaining = pick(traffic, 'remaining_bytes', 'remaining') ??
    (num(limit) !== null && num(used) !== null ? Math.max(0, num(limit)! - num(used)!) : null);
  const services = listOf(d.services ?? d.protocols ?? d.protocol_status ?? []);
  const events = listOf(d.recent_events ?? d.events ?? []);
  const alerts = listOf(d.alerts ?? []);
  const daily = listOf(d.traffic_daily ?? d.daily_traffic ?? d.chart ?? []);
  const fmtN = (v: any) => { const n = num(v); return n === null ? '—' : n.toLocaleString(locale); };
  const resources: [string, number | null][] = [
    [t('cpu'), pct(null, null, pick(sys, 'cpu_percent', 'cpu_usage', 'cpu'))],
    [t('ram'), pct(pick(sys, 'memory_used_bytes', 'ram_used_bytes'), pick(sys, 'memory_total_bytes', 'ram_total_bytes'), pick(sys, 'memory_percent', 'ram_percent', 'memory_usage'))],
    [t('disk'), pct(pick(sys, 'disk_used_bytes'), pick(sys, 'disk_total_bytes'), pick(sys, 'disk_percent', 'disk_usage'))],
  ];
  return <div className="space-y-4">
    <FreshnessBanner data={d} />
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
      <Stat title={t('totalUsers')} value={fmtN(pick(users, 'total', 'total_users', 'count'))} />
      <Stat title={t('active')} value={fmtN(pick(users, 'active', 'active_users'))} />
      <Stat title={t('disabled')} value={fmtN(pick(users, 'disabled', 'disabled_users'))} />
      <Stat title={t('expired')} value={fmtN(pick(users, 'expired', 'expired_users'))} />
      <Stat title={t('onlineUsers')} value={fmtN(pick(d, 'online_users') ?? pick(users, 'online_users', 'online'))}
        sub={`${t('activeConnections')}: ${fmtN(pick(d, 'active_connections') ?? pick(users, 'active_connections'))}`} />
      <Stat title={t('networkRate')}
        value={`↓ ${fmtRate(pick(d.network ?? sys, 'rx_rate_bytes_per_sec'), locale)}`}
        sub={`↑ ${fmtRate(pick(d.network ?? sys, 'tx_rate_bytes_per_sec'), locale)}`} />
      <Stat title={t('trafficUsed')} value={fmtBytes(used, locale)} />
      <Stat title={t('trafficRemaining')} value={remaining === null ? t('unlimited') : fmtBytes(remaining, locale)}
        sub={limit ? `${t('limit')}: ${fmtBytes(limit, locale)}` : undefined} />
      <Card className="col-span-2">
        <p className="text-muted text-xs mb-3">{t('server')}</p>
        <div className="space-y-2.5">{resources.map(([name, p]) =>
          <div key={name} className="flex items-center gap-3 text-sm"><span className="w-16 text-muted">{name}</span><div className="flex-1"><Progress percent={p} /></div></div>)}
        </div>
      </Card>
    </div>

    {alerts.length > 0 && <Card className="!border-amber-500/40">
      <h3 className="font-bold mb-3 text-amber-300">⚠ {t('alerts')}</h3>
      <ul className="space-y-2 text-sm">{alerts.map((a: any, i: number) =>
        <li key={i} className="bg-amber-500/10 border border-amber-500/30 rounded-md px-3 py-2">
          {typeof a === 'string' ? a : pick(a, 'message', 'title', 'text') ?? JSON.stringify(a)}</li>)}</ul>
    </Card>}

    <div className="grid lg:grid-cols-5 gap-4">
      <Card className="lg:col-span-3"><h3 className="font-bold mb-3">{t('dailyTraffic')}</h3><Chart rows={daily} /></Card>
      <Card className="lg:col-span-2"><h3 className="font-bold mb-3">{t('services')}</h3>
        {services.length === 0 ? <Empty /> : <ul className="space-y-2">{services.map((s: any, i: number) =>
          <li key={i} className="flex items-center justify-between gap-2 bg-panel2 border border-line rounded-md px-3 py-2.5 text-sm">
            <span dir="ltr" className="font-medium">{pick(s, 'name', 'protocol', 'id') ?? '—'}</span>
            <Badge value={String(pick(s, 'status', 'state') ?? (s.enabled === false ? 'disabled' : s.enabled ? 'active' : 'unknown'))} />
          </li>)}</ul>}
      </Card>
    </div>

    <div className="grid lg:grid-cols-5 gap-4">
      <Card className="lg:col-span-3"><h3 className="font-bold mb-3">{t('resourceHistory')}</h3>
        {history.loading ? <Spinner /> : <ResourceChart rows={history.data ?? []} />}</Card>
      <Card className="lg:col-span-2"><h3 className="font-bold mb-3">{t('tlsCert')}</h3>
        {d.tls ? <div className="space-y-2 text-sm">
          <div className="flex justify-between gap-3"><span className="text-muted">{t('status')}</span>
            <Badge value={String(d.tls.status ?? 'unknown')} /></div>
          {d.tls.days_left !== null && d.tls.days_left !== undefined &&
            <div className="flex justify-between gap-3"><span className="text-muted">{t('tlsDaysLeft')}</span>
              <span className="font-medium tabular-nums">{Number(d.tls.days_left).toLocaleString(locale)}</span></div>}
          {d.tls.expires_at &&
            <div className="flex justify-between gap-3"><span className="text-muted">{t('expiry')}</span>
              <span className="font-medium">{fmtDate(d.tls.expires_at, locale)}</span></div>}
          {d.tls.reason && <p className="text-xs text-muted" dir="auto">{String(d.tls.reason)}</p>}
        </div> : <Empty />}
      </Card>
    </div>

    <Card><h3 className="font-bold mb-3">{t('recentEvents')}</h3>
      {events.length === 0 ? <Empty /> : <ul className="divide-y divide-line">{events.slice(0, 10).map((e: any, i: number) =>
        <li key={i} className="py-2.5 flex flex-wrap gap-x-3 gap-y-1 text-sm">
          <span className="font-medium">{pick(e, 'type', 'action', 'event') ?? '—'}</span>
          <span className="text-muted">{pick(e, 'message', 'detail', 'details', 'description') ?? ''}</span>
          <span className="text-muted ms-auto text-xs">{fmtDate(pick(e, 'created_at', 'time', 'at'), locale)}</span>
        </li>)}</ul>}
    </Card>
  </div>;
}
