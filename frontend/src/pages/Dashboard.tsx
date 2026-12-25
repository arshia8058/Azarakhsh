import { api, unwrap, listOf, pick, num, fmtBytes, fmtDate, fmtRate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, Card, Empty, ErrorBox, FreshnessBanner, Progress, ResourceChart, Spinner, useFetch } from '../lib/ui';

/* آذرخش storm-strip: one segmented obsidian band instead of a grid of
   identical stat cards. Amber = the bolt / live signal, accent = ice. */

function Bolt({ className = 'w-4 h-4' }: { className?: string }) {
  return <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden className={className}>
    <path d="M13.2 2 4.6 13.4h5L8.4 22l8.9-11.7h-5.1L13.2 2Z" /></svg>;
}
function Head({ title, tone = 'text-primary' }: { title: string; tone?: string }) {
  return <div className="flex items-center gap-2.5 mb-4">
    <span className={`${tone} shrink-0`}><Bolt className="w-4 h-4" /></span>
    <h3 className="font-extrabold text-[15px] tracking-tight">{title}</h3>
    <span aria-hidden className="h-px flex-1 bg-gradient-to-l from-transparent via-line to-accent/50" />
  </div>;
}
function Seg({ title, value, sub, tone = 'text-text', bar }: {
  title: string; value: string; sub?: string; tone?: string; bar?: string;
}) {
  return <div className="relative px-4 py-4 sm:px-5 min-w-0 bg-panel/70">
    <span aria-hidden className={`bolt-cut-sm absolute top-0 start-0 h-[3px] w-10 ${bar ?? 'bg-line'}`} />
    <p className="text-faint text-[11.5px] font-bold">{title}</p>
    <p className={`text-[22px] sm:text-2xl font-extrabold mt-1 leading-tight tabular-nums truncate ${tone}`} dir="auto">{value}</p>
    {sub && <p className="text-xs text-muted mt-1 truncate" dir="auto">{sub}</p>}
  </div>;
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
  const last = coords[coords.length - 1];
  return <div dir="ltr">
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-48" role="img">
      <defs>
        <linearGradient id="az-traffic" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#FFB224" stopOpacity=".34" />
          <stop offset="100%" stopColor="#FFB224" stopOpacity="0" />
        </linearGradient>
      </defs>
      {[.25, .5, .75].map(g => <line key={g} x1={pad} x2={W - pad}
        y1={H - 24 - g * (H - 44)} y2={H - 24 - g * (H - 44)}
        stroke="currentColor" className="text-lineSoft" strokeDasharray="3 5" />)}
      <polygon points={`${pad},${H - 24} ${line} ${W - pad},${H - 24}`} fill="url(#az-traffic)" />
      <polyline points={line} fill="none" stroke="#FFB224" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
      {coords.map(([x, y], i) => <circle key={i} cx={x} cy={y} r="3" fill="#05070C" stroke="#FFB224" strokeWidth="2">
        <title>{pts[i].label}: {fmtBytes(pts[i].value, locale)}</title></circle>)}
      <circle cx={last[0]} cy={last[1]} r="9" fill="rgba(255,178,36,.18)" />
      <circle cx={last[0]} cy={last[1]} r="4" fill="#FFB224" />
    </svg>
    <div className="flex justify-between text-[11px] text-faint tabular-nums" dir="ltr">
      <span>{pts[0].label}</span>
      <span className="text-primaryText font-bold">{fmtBytes(max, locale)}</span>
      <span>{pts[pts.length - 1].label}</span>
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
  const online = pick(d, 'online_users') ?? pick(users, 'online_users', 'online');
  return <div className="space-y-4">
    <FreshnessBanner data={d} />

    {/* ── storm strip: live signal first, then the user ledger ── */}
    <section className="relative overflow-hidden rounded-3xl border border-line bg-gradient-to-bl from-panel2 via-panel to-ink shadow-card animate-fadeUp">
      <span aria-hidden className="absolute inset-0 storm-lines pointer-events-none" />
      <span aria-hidden className="absolute -top-10 -start-6 w-44 h-44 rounded-full bg-primary/15 blur-3xl" />
      <span aria-hidden className="absolute -bottom-16 end-10 w-52 h-52 rounded-full bg-accent/15 blur-3xl" />
      <span aria-hidden className="absolute top-0 end-0 text-primary/10 select-none"><Bolt className="w-28 h-28 -rotate-12 translate-x-6 -translate-y-4" /></span>
      <div className="relative grid lg:grid-cols-12">
        <div className="lg:col-span-4 px-5 py-5 sm:px-6 border-b lg:border-b-0 lg:border-e border-lineSoft">
          <p className="flex items-center gap-2 text-[11.5px] font-bold text-primaryText">
            <span className="relative flex w-2 h-2">
              <span className="relative inline-flex w-2 h-2 rounded-full bg-success animate-liveDot" />
            </span>{t('onlineUsers')}</p>
          <p className="text-5xl sm:text-6xl font-black leading-none mt-3 tabular-nums text-text drop-shadow-[0_0_18px_rgba(255,178,36,.25)]" dir="auto">
            {fmtN(online)}</p>
          <p className="text-sm text-muted mt-3">{t('activeConnections')}:
            <span className="text-accentText font-extrabold tabular-nums"> {fmtN(pick(d, 'active_connections') ?? pick(users, 'active_connections'))}</span></p>
          <div className="mt-4 flex items-end gap-5" dir="ltr">
            <div><p className="text-[11px] text-faint font-bold">{t('networkRate')} ↓</p>
              <p className="text-lg font-extrabold tabular-nums text-primaryText">{fmtRate(pick(d.network ?? sys, 'rx_rate_bytes_per_sec'), locale)}</p></div>
            <div><p className="text-[11px] text-faint font-bold">↑</p>
              <p className="text-lg font-extrabold tabular-nums text-accentText">{fmtRate(pick(d.network ?? sys, 'tx_rate_bytes_per_sec'), locale)}</p></div>
          </div>
        </div>
        <div className="lg:col-span-8 grid grid-cols-2 xl:grid-cols-4 gap-px bg-lineSoft/70">
          <Seg title={t('totalUsers')} value={fmtN(pick(users, 'total', 'total_users', 'count'))} bar="bg-accent" />
          <Seg title={t('active')} value={fmtN(pick(users, 'active', 'active_users'))} tone="text-success" bar="bg-success" />
          <Seg title={t('disabled')} value={fmtN(pick(users, 'disabled', 'disabled_users'))} tone="text-muted" />
          <Seg title={t('expired')} value={fmtN(pick(users, 'expired', 'expired_users'))} tone="text-warning" bar="bg-warning" />
          <div className="col-span-2 xl:col-span-4 grid grid-cols-1 sm:grid-cols-2 gap-px bg-lineSoft/70">
            <Seg title={t('trafficUsed')} value={fmtBytes(used, locale)} tone="text-primaryText" bar="bg-primary" />
            <Seg title={t('trafficRemaining')}
              value={remaining === null ? t('unlimited') : fmtBytes(remaining, locale)}
              sub={limit ? `${t('limit')}: ${fmtBytes(limit, locale)}` : undefined}
              tone="text-accentText" bar="bg-accent" />
          </div>
        </div>
      </div>
      <div className="relative border-t border-lineSoft bg-ink/40 px-5 py-4 sm:px-6">
        <div className="flex items-center gap-2.5 mb-3">
          <span className="text-accentText"><Bolt className="w-3.5 h-3.5" /></span>
          <p className="text-xs font-extrabold text-muted">{t('server')}</p>
          <span aria-hidden className="h-px flex-1 bg-lineSoft" />
        </div>
        <div className="grid sm:grid-cols-3 gap-x-8 gap-y-3">
          {resources.map(([name, p]) =>
            <div key={name} className="flex items-center gap-3 text-sm min-w-0">
              <span className="w-14 shrink-0 text-muted text-xs font-bold">{name}</span>
              <div className="flex-1 min-w-0"><Progress percent={p} /></div>
            </div>)}
        </div>
      </div>
    </section>

    {alerts.length > 0 && <Card className="!border-warning/40 !bg-warning/5">
      <Head title={t('alerts')} tone="text-warning" />
      <ul className="space-y-2 text-sm">{alerts.map((a: any, i: number) =>
        <li key={i} className="flex gap-2.5 bg-warning/10 border border-warning/30 rounded-xl px-3 py-2.5">
          <span className="text-warning shrink-0 mt-0.5"><Bolt className="w-3.5 h-3.5" /></span>
          <span>{typeof a === 'string' ? a : pick(a, 'message', 'title', 'text') ?? JSON.stringify(a)}</span></li>)}</ul>
    </Card>}

    <div className="grid lg:grid-cols-5 gap-4">
      <Card className="lg:col-span-3"><Head title={t('dailyTraffic')} /><Chart rows={daily} /></Card>
      <Card className="lg:col-span-2"><Head title={t('services')} tone="text-accentText" />
        {services.length === 0 ? <Empty /> : <ul className="space-y-2">{services.map((s: any, i: number) => {
          const st = String(pick(s, 'status', 'state') ?? (s.enabled === false ? 'disabled' : s.enabled ? 'active' : 'unknown'));
          const up = st.toLowerCase() === 'running'; // green only with real data evidence, never enabled/ping
          return <li key={i} className="flex items-center justify-between gap-2 bg-panel2/70 border border-lineSoft hover:border-line rounded-xl px-3 py-2.5 text-sm transition">
            <span className="flex items-center gap-2.5 min-w-0">
              <span aria-hidden className={`w-2 h-2 shrink-0 rotate-45 ${up ? 'bg-success shadow-[0_0_8px_rgba(52,211,153,.8)]' : 'bg-faint'}`} />
              <span className="min-w-0">
                <span dir="ltr" className="font-semibold truncate block">{pick(s, 'name', 'protocol', 'id') ?? '—'}</span>
                {/* Per-core version as reported by the sync script
                    (probed from the binary); honest "not reported"
                    until then — never the panel version. */}
                <span className="text-[11px] text-faint truncate block" dir="auto">
                  {t('coreVersion')}: <span dir="ltr">{s.core ? `${s.core} ` : ''}{s.core_version ?? t('coreVersionUnknown')}</span>
                </span>
              </span>
            </span>
            <Badge value={st} />
          </li>;
        })}</ul>}
      </Card>
    </div>

    <div className="grid lg:grid-cols-5 gap-4">
      <Card className="lg:col-span-3"><Head title={t('resourceHistory')} tone="text-accentText" />
        {history.loading ? <Spinner /> : <ResourceChart rows={history.data ?? []} />}</Card>
      <Card className="lg:col-span-2"><Head title={t('tlsCert')} />
        {d.tls ? <div className="space-y-1 text-sm">
          <div className="flex items-center justify-between gap-3 py-2 border-b border-lineSoft">
            <span className="text-muted">{t('status')}</span><Badge value={String(d.tls.status ?? 'unknown')} /></div>
          {d.tls.days_left !== null && d.tls.days_left !== undefined &&
            <div className="flex items-center justify-between gap-3 py-2 border-b border-lineSoft">
              <span className="text-muted">{t('tlsDaysLeft')}</span>
              <span className="text-2xl font-black tabular-nums text-primaryText">{Number(d.tls.days_left).toLocaleString(locale)}</span></div>}
          {d.tls.expires_at &&
            <div className="flex items-center justify-between gap-3 py-2 border-b border-lineSoft">
              <span className="text-muted">{t('expiry')}</span>
              <span className="font-semibold">{fmtDate(d.tls.expires_at, locale)}</span></div>}
          {d.tls.reason && <p className="text-xs text-muted pt-2" dir="auto">{String(d.tls.reason)}</p>}
        </div> : <Empty />}
      </Card>
    </div>

    <Card><Head title={t('recentEvents')} tone="text-accentText" />
      {events.length === 0 ? <Empty /> : <ol className="relative ms-2 border-s border-lineSoft">
        {events.slice(0, 10).map((e: any, i: number) =>
          <li key={i} className="relative ps-6 py-2.5 flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
            <span aria-hidden className={`absolute -start-[5px] top-4 w-[9px] h-[9px] rotate-45 border border-ink ${i === 0 ? 'bg-primary shadow-glow' : 'bg-line'}`} />
            <span className="font-bold" dir="auto">{pick(e, 'type', 'action', 'event') ?? '—'}</span>
            <span className="text-muted" dir="auto">{pick(e, 'message', 'detail', 'details', 'description') ?? ''}</span>
            <span className="text-faint ms-auto text-xs tabular-nums whitespace-nowrap">{fmtDate(pick(e, 'created_at', 'time', 'at'), locale)}</span>
          </li>)}
      </ol>}
    </Card>
  </div>;
}
