import React, { useCallback, useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { useI18n } from './i18n';
import { fmtDate } from './api';

export function useFetch<T>(fn: () => Promise<T>, deps: any[] = [], refreshMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(async () => {
    setLoading(true); setError(null);
    try { setData(await fn()); }
    catch (e: any) { setError(e?.message || String(e)); }
    finally { setLoading(false); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { reload(); }, [reload]);
  // Live pages (online/offline, dashboard) must not freeze on the
  // first snapshot: re-fetch quietly on an interval when asked.
  useEffect(() => {
    if (!refreshMs) return;
    const id = setInterval(() => { fn().then(setData).catch(() => {}); }, refreshMs);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshMs, ...deps]);
  return { data, error, loading, reload, setData };
}

const BoltMark = ({ className = 'w-4 h-4' }: { className?: string }) =>
  <svg viewBox="0 0 24 24" className={className} aria-hidden="true"><path d="M13.5 2L5 13.5h5L8.5 22 19 10h-5.5z" fill="currentColor" /></svg>;

/** Freshness line for live pages: generated_at + last agent ingest,
 * with a visible stale warning when the core agent stops reporting.
 * Pages using it auto-refresh every 30s (useFetch refreshMs). */
export function FreshnessBanner({ data }: { data: any }) {
  const { t, locale } = useI18n();
  if (!data || (data.generated_at === undefined && data.last_ingest_at === undefined)) return null;
  const stale = data.ingest_stale === true;
  // Honest cause, not a generic "stale data" label (which read as
  // "cores are outdated"): not_setup = no token/agent never
  // launched, never_reported = token exists but agent silent since
  // forever, stale = agent stopped after reporting.
  const cause = data.agent_state === 'not_setup' ? t('agentNotSetup')
    : data.agent_state === 'never_reported' ? t('agentNeverReported')
    : data.agent_state === 'stale' ? t('agentStale')
    : t('dataStale');
  return <div role={stale ? 'alert' : undefined} className={`flex flex-wrap items-center gap-x-4 gap-y-1 text-xs bolt-cut-sm px-3.5 py-2 border ${
      stale ? 'bg-warning/10 border-warning/40 text-warning'
            : 'bg-panel2/70 border-lineSoft text-muted'}`}>
    <span className={`w-2 h-2 rounded-full shrink-0 ${stale ? 'bg-warning' : 'bg-success animate-liveDot'}`} aria-hidden="true" />
    {stale && <span className="font-bold inline-flex items-center gap-1.5"><BoltMark className="w-3.5 h-3.5" />{cause}</span>}
    {stale && typeof data.ingest_age_seconds === 'number' &&
      <span dir="auto">{Number(data.ingest_age_seconds).toLocaleString(locale)} {t('agentAge')}</span>}
    <span>{t('lastAgentReport')}: <span className="text-text/80">{data.last_ingest_at ? fmtDate(data.last_ingest_at, locale) : '—'}</span></span>
    {data.generated_at && <span>{t('generatedAt')}: <span className="text-text/80">{fmtDate(data.generated_at, locale)}</span></span>}
    <span className="ms-auto text-faint">{t('autoRefresh')}</span>
  </div>;
}

export const Card = ({ children, className = '' }: { children: React.ReactNode; className?: string }) =>
  <div className={`az-card bg-panel border border-lineSoft rounded-2xl shadow-card p-4 sm:p-5 animate-fadeUp ${className}`}>{children}</div>;

export const btn = 'inline-flex items-center justify-center gap-1.5 rounded-xl px-4 py-2 text-sm font-semibold min-h-[40px] transition duration-150 active:scale-[.98] disabled:opacity-50 disabled:pointer-events-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-ink';
export const btnPrimary = `${btn} bolt-cut-sm !rounded-none bg-bolt text-ink font-extrabold hover:brightness-110 hover:shadow-glow`;
export const btnGhost = `${btn} bg-panel2/50 border border-line text-text hover:border-accent/60 hover:text-accentText hover:bg-panel2`;
export const btnDanger = `${btn} bg-transparent border border-line text-red-300 hover:border-red-400/60 hover:bg-red-500/15`;
export const input = 'w-full bg-input border border-line rounded-xl px-3 py-2 text-sm min-h-[40px] text-text placeholder:text-faint outline-none transition focus:border-accent/70 focus:ring-2 focus:ring-accent/25 hover:border-line';
export const label = 'block text-xs font-bold text-muted mb-1.5';

export function Spinner() {
  const { t } = useI18n();
  return <div className="py-10 px-2" role="status" aria-label={t('loading')}>
    <div className="flex items-center justify-center gap-2.5 text-muted mb-5">
      <span className="text-primary animate-boltPulse"><BoltMark className="w-5 h-5" /></span>
      <span className="text-sm font-medium">{t('loading')}</span>
    </div>
    <div className="max-w-md mx-auto space-y-2.5" aria-hidden="true">
      <div className="skeleton h-3.5 w-2/5 mx-auto" />
      <div className="skeleton h-3.5 w-full" />
      <div className="skeleton h-3.5 w-4/5 mx-auto" />
    </div>
  </div>;
}
export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  const { t } = useI18n();
  return <div role="alert" className="bolt-cut border border-red-500/40 bg-red-500/10 text-red-200 p-4 flex flex-wrap items-center gap-3 animate-fadeUp">
    <span className="grid place-items-center w-9 h-9 shrink-0 bolt-cut-sm bg-red-500/20 text-red-300" aria-hidden="true">
      <svg viewBox="0 0 24 24" className="w-5 h-5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><path d="M12 8v5M12 16.5v.5" /><path d="M10.3 3.8L2.6 17a2 2 0 001.7 3h15.4a2 2 0 001.7-3L13.7 3.8a2 2 0 00-3.4 0z" /></svg>
    </span>
    <span className="text-sm flex-1 min-w-[180px]"><span className="font-bold">{t('error')}:</span> <span dir="ltr">{error}</span></span>
    {onRetry && <button className={btnGhost} onClick={onRetry}>{t('retry')}</button>}
  </div>;
}
export function Empty() {
  const { t } = useI18n();
  return <div className="py-10 px-4 text-center">
    <div className="mx-auto mb-3 grid place-items-center w-12 h-12 bolt-cut bg-panel2 border border-lineSoft text-faint" aria-hidden="true">
      <svg viewBox="0 0 24 24" className="w-6 h-6" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round"><path d="M13.5 2.5L5.5 13.5h4.8L8.8 21.5 18.5 10h-4.8z" strokeDasharray="3.5 2.5" /></svg>
    </div>
    <p className="text-muted text-sm">{t('empty')}</p>
  </div>;
}

export function Badge({ value }: { value: string }) {
  const v = String(value || 'unknown').toLowerCase();
  const tone = ['active','running','healthy','ok'].includes(v) ? 'bg-success/12 text-success border-success/40'
    : ['expired','revoked','unhealthy','failed','down','error','volume_exceeded','config_error','data_disruption'].includes(v) ? 'bg-red-500/12 text-red-300 border-red-500/40'
    : ['disabled','offline','stopped','enabled','online','up'].includes(v) ? 'bg-panel2 text-muted border-line'
    : ['owner'].includes(v) ? 'bg-primary/15 text-primaryText border-primary/50'
    : ['admin','operator','viewer'].includes(v) ? 'bg-accent/12 text-accentText border-accent/40'
    : 'bg-warning/12 text-warning border-warning/40';
  const dot = ['active','running','healthy','ok'].includes(v) ? 'bg-success'
    : ['expired','revoked','unhealthy','failed','down','error','volume_exceeded','config_error','data_disruption'].includes(v) ? 'bg-red-400'
    : ['disabled','offline','stopped','enabled','online','up'].includes(v) ? 'bg-faint'
    : ['owner'].includes(v) ? 'bg-primary'
    : ['admin','operator','viewer'].includes(v) ? 'bg-accent' : 'bg-warning';
  const { t } = useI18n();
  const text = v === 'active' ? t('active') : v === 'disabled' ? t('disabled') : v === 'expired' ? t('expired')
    : v === 'enabled' ? t('enabled') : v === 'checking' ? t('healthChecking') : v === 'running' ? t('healthRunning') : v === 'config_error' ? t('healthConfigError') : v === 'data_disruption' ? t('healthDataDisruption') : v === 'needs_review' ? t('healthNeedsReview') : v === 'online' || v === 'up' ? t('online')
    : v === 'offline' || v === 'stopped' || v === 'down' ? t('offline') : v === 'healthy' || v === 'ok' ? t('healthy')
    : v === 'revoked' ? t('revoked') : v === 'not_started' ? t('notStarted') : v === 'volume_exceeded' ? t('volumeExceeded')
    : v === 'pending' ? t('disconnectPending') : v === 'failed' ? t('disconnectFailed')
    : v === 'acked' ? t('disconnectAcked')
    : ['owner','admin','operator','viewer'].includes(v) ? t(('role' + v[0].toUpperCase() + v.slice(1)) as any) : value || t('unknown');
  return <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 bolt-cut-sm border text-xs font-bold whitespace-nowrap ${tone}`}>
    <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dot}`} aria-hidden="true" />{text}</span>;
}

export function Progress({ percent }: { percent: number | null }) {
  if (percent === null || !Number.isFinite(percent)) return <span className="text-muted text-sm">—</span>;
  const p = Math.max(0, Math.min(100, percent));
  const fill = p > 90 ? 'bg-gradient-to-r from-red-500 to-red-400' : p > 70 ? 'bg-gradient-to-r from-warning to-primary' : 'bg-bolt';
  return <div className="flex items-center gap-2 min-w-[110px]" role="progressbar" aria-valuenow={Math.round(p)} aria-valuemin={0} aria-valuemax={100}>
    <div className="flex-1 h-2 bolt-cut-sm bg-lineSoft overflow-hidden">
      <div className={`h-full transition-all duration-500 ${fill}`} style={{ width: `${p}%` }} />
    </div><span className="text-xs text-muted tabular-nums font-semibold" dir="ltr">{p.toFixed(0)}%</span>
  </div>;
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    closeRef.current?.focus();
    return () => document.removeEventListener('keydown', onKey);
  }, [onClose]);
  return <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-end sm:items-center justify-center p-3 animate-overlayIn" onClick={onClose}>
    <div role="dialog" aria-modal="true" aria-label={title}
      className="az-card bg-panel border border-line rounded-2xl w-full max-w-lg shadow-pop max-h-[90vh] overflow-y-auto p-5 animate-fadeUp" onClick={e => e.stopPropagation()}>
      <div className="flex items-center justify-between gap-3 mb-4">
        <h3 className="font-extrabold text-text flex items-center gap-2"><span className="text-primary"><BoltMark className="w-4 h-4" /></span>{title}</h3>
        <button ref={closeRef} onClick={onClose} aria-label="close"
          className="grid place-items-center w-9 h-9 bolt-cut-sm border border-line text-muted hover:text-text hover:border-accent/60 transition">
          <svg viewBox="0 0 24 24" className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round"><path d="M6 6l12 12M18 6L6 18" /></svg>
        </button>
      </div>
      {children}
    </div>
  </div>;
}

export function CopyBtn({ text, small }: { text: string; small?: boolean }) {
  const { t } = useI18n(); const [done, setDone] = useState(false);
  return <button className={`${small ? `${btnGhost} !px-2.5 !py-1.5 !min-h-[34px] text-xs` : btnGhost} ${done ? '!border-success/60 !text-success' : ''}`}
    aria-live="polite"
    onClick={async () => { try { await navigator.clipboard.writeText(text); } catch { /* clipboard may be unavailable */ } setDone(true); setTimeout(() => setDone(false), 1500); }}>
    {done
      ? <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M4.5 12.5l5 5L19.5 7" /></svg>
      : <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M5 15V6a2 2 0 012-2h9" /></svg>}
    {done ? t('copied') : t('copy')}</button>;
}

export function Qr({ value }: { value: string }) {
  const [src, setSrc] = useState('');
  useEffect(() => { let live = true; QRCode.toDataURL(value, { width: 280, margin: 1, color: { dark: '#05070C', light: '#ffffff' } })
    .then(u => { if (live) setSrc(u); }).catch(() => {}); return () => { live = false; }; }, [value]);
  if (!src) return <Spinner />;
  return <div className="relative w-60 h-60 mx-auto p-2 bolt-cut bg-white shadow-glow">
    <img src={src} alt="QR" className="w-full h-full" />
  </div>;
}

export function Confirm({ message, onOk, onClose }: { message: string; onOk: () => void; onClose: () => void }) {
  const { t } = useI18n();
  return <Modal title={t('confirm')} onClose={onClose}>
    <p className="text-sm text-muted mb-5 leading-7">{message}</p>
    <div className="flex gap-2 justify-end"><button className={btnGhost} onClick={onClose}>{t('cancel')}</button>
      <button className={btnDanger} onClick={() => { onOk(); onClose(); }}>{t('apply')}</button></div>
  </Modal>;
}
export const errMsg = (e: any) => e?.message || String(e);

/** Tiny dependency-free resource-history chart (CPU% + RAM% lines). */
export function ResourceChart({ rows }: { rows: any[] }) {
  const { t, locale } = useI18n();
  const pts = rows.map(r => ({
    at: Number(r.sampled_at ?? 0),
    cpu: Math.max(0, Math.min(100, Number(r.cpu_percent ?? 0))),
    ram: Math.max(0, Math.min(100, Number(r.memory_percent ??
      (r.memory_total_bytes ? (r.memory_used_bytes / r.memory_total_bytes) * 100 : 0)))),
  })).filter(p => p.at > 0);
  if (!pts.length) return <Empty />;
  const W = 720, H = 160, pad = 8;
  const step = pts.length > 1 ? (W - pad * 2) / (pts.length - 1) : 0;
  const x = (i: number) => pad + i * step;
  const y = (v: number) => H - 20 - (v / 100) * (H - 36);
  const line = (key: 'cpu' | 'ram') => pts.map((p, i) => `${x(i)},${y(p[key])}`).join(' ');
  const area = `${pad},${H - 20} ${line('cpu')} ${x(pts.length - 1)},${H - 20}`;
  const fmtT = (ts: number) => new Date(ts * 1000).toLocaleTimeString(locale,
    { hour: '2-digit', minute: '2-digit' });
  const last = pts[pts.length - 1];
  return <div dir="ltr">
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-40" role="img">
      <defs>
        <linearGradient id="az-cpu-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#FFB224" stopOpacity=".28" />
          <stop offset="1" stopColor="#FFB224" stopOpacity="0" />
        </linearGradient>
      </defs>
      {[25, 50, 75].map(g => <line key={g} x1={pad} x2={W - pad} y1={y(g)} y2={y(g)}
        stroke="rgba(125,211,252,.14)" strokeDasharray="3 4" />)}
      <polygon points={area} fill="url(#az-cpu-fill)" />
      <polyline points={line('ram')} fill="none" stroke="#38BDF8" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
      <polyline points={line('cpu')} fill="none" stroke="#FFB224" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={x(pts.length - 1)} cy={y(last.cpu)} r="3.5" fill="#FFCF6B" stroke="#05070C" strokeWidth="1.5" />
      <circle cx={x(pts.length - 1)} cy={y(last.ram)} r="3.5" fill="#7DD3FC" stroke="#05070C" strokeWidth="1.5" />
    </svg>
    <div className="flex justify-between text-[11px] text-muted">
      <span>{fmtT(pts[0].at)}</span>
      <span className="inline-flex items-center gap-3">
        <span className="inline-flex items-center gap-1.5"><span className="inline-block w-4 h-[3px] rounded bg-primary" aria-hidden="true" />{t('cpu')} {last.cpu.toFixed(0)}%</span>
        <span className="inline-flex items-center gap-1.5"><span className="inline-block w-4 h-[3px] rounded bg-accent" aria-hidden="true" />{t('ram')} {last.ram.toFixed(0)}%</span>
      </span>
      <span>{fmtT(last.at)}</span>
    </div>
  </div>;
}
