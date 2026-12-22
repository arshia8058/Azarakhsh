import React, { useCallback, useEffect, useState } from 'react';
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

/** Freshness line for live pages: generated_at + last agent ingest,
 * with a visible stale warning when the core agent stops reporting.
 * Pages using it auto-refresh every 30s (useFetch refreshMs). */
export function FreshnessBanner({ data }: { data: any }) {
  const { t, locale } = useI18n();
  if (!data || (data.generated_at === undefined && data.last_ingest_at === undefined)) return null;
  const stale = data.ingest_stale === true;
  return <div className={`flex flex-wrap items-center gap-x-4 gap-y-1 text-xs rounded-md px-3 py-2 border ${
      stale ? 'bg-amber-500/10 border-amber-500/40 text-amber-200'
            : 'bg-panel2 border-line text-muted'}`}>
    {stale && <span className="font-bold">⚠ {t('dataStale')}</span>}
    <span>{t('lastAgentReport')}: {data.last_ingest_at ? fmtDate(data.last_ingest_at, locale) : '—'}</span>
    {data.generated_at && <span>{t('generatedAt')}: {fmtDate(data.generated_at, locale)}</span>}
    <span className="ms-auto">{t('autoRefresh')}</span>
  </div>;
}

export const Card = ({ children, className = '' }: { children: React.ReactNode; className?: string }) =>
  <div className={`bg-panel border border-[#262f3f] rounded-lg shadow-card p-4 sm:p-5 animate-fadeUp ${className}`}>{children}</div>;

export const btn = 'inline-flex items-center justify-center gap-1.5 rounded-md px-4 py-2 text-sm font-semibold min-h-[38px] transition disabled:opacity-50 disabled:pointer-events-none';
export const btnPrimary = `${btn} bg-primary text-white hover:bg-primaryHover`;
export const btnGhost = `${btn} bg-transparent border border-line text-slate-100 hover:bg-panel2`;
export const btnDanger = `${btn} bg-transparent border border-line text-red-300 hover:bg-red-500/15`;
export const input = 'w-full bg-[#171c26] border border-line rounded-md px-3 py-2 text-sm min-h-[38px] text-slate-100 placeholder:text-[#718096] outline-none focus:border-primary focus:ring-1 focus:ring-primary transition';
export const label = 'block text-xs font-medium text-muted mb-1.5';

export function Spinner() {
  const { t } = useI18n();
  return <div className="flex items-center gap-3 text-muted py-10 justify-center"><span className="w-5 h-5 rounded-full border-2 border-line border-t-primaryText animate-spin" />{t('loading')}</div>;
}
export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  const { t } = useI18n();
  return <div className="border border-red-500/40 bg-red-500/10 text-red-200 rounded-lg p-4 flex flex-wrap items-center gap-3">
    <span className="text-sm">{t('error')}: <span dir="ltr">{error}</span></span>
    {onRetry && <button className={btnGhost} onClick={onRetry}>{t('retry')}</button>}
  </div>;
}
export function Empty() { const { t } = useI18n(); return <p className="text-muted text-sm py-8 text-center">{t('empty')}</p>; }

export function Badge({ value }: { value: string }) {
  const v = String(value || 'unknown').toLowerCase();
  const cls = ['active','enabled','online','running','healthy','ok','up'].includes(v) ? 'bg-success/15 text-success border-success/40'
    : ['expired','revoked','unhealthy','failed','down','error','volume_exceeded'].includes(v) ? 'bg-red-500/15 text-red-300 border-red-500/40'
    : ['disabled','offline','stopped'].includes(v) ? 'bg-zinc-500/15 text-zinc-300 border-zinc-500/40'
    : 'bg-amber-500/15 text-amber-300 border-amber-500/40';
  const { t } = useI18n();
  const text = v === 'active' ? t('active') : v === 'disabled' ? t('disabled') : v === 'expired' ? t('expired')
    : v === 'enabled' ? t('enabled') : v === 'online' || v === 'running' || v === 'up' ? t('online')
    : v === 'offline' || v === 'stopped' || v === 'down' ? t('offline') : v === 'healthy' || v === 'ok' ? t('healthy')
    : v === 'revoked' ? t('revoked') : v === 'not_started' ? t('notStarted') : v === 'volume_exceeded' ? t('volumeExceeded')
    : v === 'pending' ? t('disconnectPending') : v === 'failed' ? t('disconnectFailed')
    : v === 'acked' ? t('disconnectAcked')
    : ['owner','admin','operator','viewer'].includes(v) ? t(('role' + v[0].toUpperCase() + v.slice(1)) as any) : value || t('unknown');
  return <span className={`inline-flex px-2 py-0.5 rounded border text-xs font-bold whitespace-nowrap ${cls}`}>{text}</span>;
}

export function Progress({ percent }: { percent: number | null }) {
  if (percent === null || !Number.isFinite(percent)) return <span className="text-muted text-sm">—</span>;
  const p = Math.max(0, Math.min(100, percent));
  return <div className="flex items-center gap-2 min-w-[110px]">
    <div className="flex-1 h-2 rounded-full bg-[#2d3647] overflow-hidden">
      <div className={`h-full rounded-full transition-all duration-500 ${p > 90 ? 'bg-red-400' : p > 70 ? 'bg-amber-400' : 'bg-primary'}`} style={{ width: `${p}%` }} />
    </div><span className="text-xs text-muted tabular-nums" dir="ltr">{p.toFixed(0)}%</span>
  </div>;
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  return <div className="fixed inset-0 z-50 bg-black/60 flex items-end sm:items-center justify-center p-3" onClick={onClose}>
    <div className="bg-panel border border-line rounded-[10px] w-full max-w-lg shadow-card max-h-[90vh] overflow-y-auto p-5 animate-fadeUp" onClick={e => e.stopPropagation()}>
      <div className="flex items-center justify-between mb-4"><h3 className="font-bold text-slate-100">{title}</h3>
        <button onClick={onClose} aria-label="close" className="text-muted hover:text-white text-xl leading-none px-2">×</button></div>
      {children}
    </div>
  </div>;
}

export function CopyBtn({ text, small }: { text: string; small?: boolean }) {
  const { t } = useI18n(); const [done, setDone] = useState(false);
  return <button className={small ? `${btnGhost} !px-2.5 !py-1.5 text-xs` : btnGhost}
    onClick={async () => { try { await navigator.clipboard.writeText(text); } catch { /* clipboard may be unavailable */ } setDone(true); setTimeout(() => setDone(false), 1500); }}>
    {done ? '✓ ' + t('copied') : '⧉ ' + t('copy')}</button>;
}

export function Qr({ value }: { value: string }) {
  const [src, setSrc] = useState('');
  useEffect(() => { let live = true; QRCode.toDataURL(value, { width: 280, margin: 1, color: { dark: '#000000', light: '#ffffff' } })
    .then(u => { if (live) setSrc(u); }).catch(() => {}); return () => { live = false; }; }, [value]);
  if (!src) return <Spinner />;
  return <img src={src} alt="QR" className="w-56 h-56 mx-auto rounded-md bg-white p-2" />;
}

export function Confirm({ message, onOk, onClose }: { message: string; onOk: () => void; onClose: () => void }) {
  const { t } = useI18n();
  return <Modal title={t('confirm')} onClose={onClose}>
    <p className="text-sm text-slate-300 mb-5">{message}</p>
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
  const line = (key: 'cpu' | 'ram') => pts.map((p, i) =>
    `${pad + i * step},${H - 20 - (p[key] / 100) * (H - 36)}`).join(' ');
  const fmtT = (ts: number) => new Date(ts * 1000).toLocaleTimeString(locale,
    { hour: '2-digit', minute: '2-digit' });
  return <div dir="ltr">
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-40" role="img">
      {[25, 50, 75].map(g => <line key={g} x1={pad} x2={W - pad}
        y1={H - 20 - (g / 100) * (H - 36)} y2={H - 20 - (g / 100) * (H - 36)}
        stroke="rgba(148,163,184,.18)" strokeDasharray="3 4" />)}
      <polyline points={line('cpu')} fill="none" stroke="#3182ce" strokeWidth="2.5" strokeLinejoin="round" />
      <polyline points={line('ram')} fill="none" stroke="#4fd1c5" strokeWidth="2.5" strokeLinejoin="round" />
    </svg>
    <div className="flex justify-between text-[11px] text-muted">
      <span>{fmtT(pts[0].at)}</span>
      <span><span className="text-primaryText">—</span> {t('cpu')} {pts[pts.length - 1].cpu.toFixed(0)}%
        {'  '}<span className="text-teal-300">—</span> {t('ram')} {pts[pts.length - 1].ram.toFixed(0)}%</span>
      <span>{fmtT(pts[pts.length - 1].at)}</span>
    </div>
  </div>;
}
