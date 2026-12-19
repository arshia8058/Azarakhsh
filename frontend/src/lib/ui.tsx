import React, { useCallback, useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { useI18n } from './i18n';

export function useFetch<T>(fn: () => Promise<T>, deps: any[] = []) {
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
  return { data, error, loading, reload, setData };
}

export const Card = ({ children, className = '' }: { children: React.ReactNode; className?: string }) =>
  <div className={`bg-panel border border-line rounded-2xl p-4 sm:p-5 animate-fadeUp ${className}`}>{children}</div>;

export const btn = 'inline-flex items-center justify-center gap-1.5 rounded-xl px-3.5 py-2 text-sm font-medium transition hover:brightness-110 active:scale-[.98] disabled:opacity-50 disabled:pointer-events-none';
export const btnPrimary = `${btn} bg-neon text-black shadow-glow`;
export const btnGhost = `${btn} bg-panel2 border border-line text-slate-200`;
export const btnDanger = `${btn} bg-red-500/15 border border-red-500/40 text-red-300`;
export const input = 'w-full bg-ink border border-line rounded-xl px-3 py-2.5 text-sm text-slate-100 placeholder:text-muted outline-none focus:border-neonDim focus:ring-2 focus:ring-neon/20 transition';
export const label = 'block text-xs font-medium text-muted mb-1.5';

export function Spinner() {
  const { t } = useI18n();
  return <div className="flex items-center gap-3 text-muted py-10 justify-center"><span className="w-5 h-5 rounded-full border-2 border-line border-t-neon animate-spin" />{t('loading')}</div>;
}
export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  const { t } = useI18n();
  return <div className="border border-red-500/40 bg-red-500/10 text-red-200 rounded-2xl p-4 flex flex-wrap items-center gap-3">
    <span className="text-sm">{t('error')}: <span dir="ltr">{error}</span></span>
    {onRetry && <button className={btnGhost} onClick={onRetry}>{t('retry')}</button>}
  </div>;
}
export function Empty() { const { t } = useI18n(); return <p className="text-muted text-sm py-8 text-center">{t('empty')}</p>; }

export function Badge({ value }: { value: string }) {
  const v = String(value || 'unknown').toLowerCase();
  const cls = ['active','enabled','online','running','healthy','ok','up'].includes(v) ? 'bg-neon/15 text-neon border-neon/40'
    : ['expired','revoked','unhealthy','failed','down','error'].includes(v) ? 'bg-red-500/15 text-red-300 border-red-500/40'
    : ['disabled','offline','stopped'].includes(v) ? 'bg-zinc-500/15 text-zinc-300 border-zinc-500/40'
    : 'bg-amber-500/15 text-amber-300 border-amber-500/40';
  const { t } = useI18n();
  const text = v === 'active' ? t('active') : v === 'disabled' ? t('disabled') : v === 'expired' ? t('expired')
    : v === 'enabled' ? t('enabled') : v === 'online' || v === 'running' || v === 'up' ? t('online')
    : v === 'offline' || v === 'stopped' || v === 'down' ? t('offline') : v === 'healthy' || v === 'ok' ? t('healthy')
    : v === 'revoked' ? t('revoked') : value || t('unknown');
  return <span className={`inline-flex px-2 py-0.5 rounded-full border text-xs whitespace-nowrap ${cls}`}>{text}</span>;
}

export function Progress({ percent }: { percent: number | null }) {
  if (percent === null || !Number.isFinite(percent)) return <span className="text-muted text-sm">—</span>;
  const p = Math.max(0, Math.min(100, percent));
  return <div className="flex items-center gap-2 min-w-[110px]">
    <div className="flex-1 h-2 rounded-full bg-ink border border-line overflow-hidden">
      <div className={`h-full rounded-full transition-all duration-500 ${p > 90 ? 'bg-red-400' : p > 70 ? 'bg-amber-400' : 'bg-neon'}`} style={{ width: `${p}%` }} />
    </div><span className="text-xs text-muted tabular-nums" dir="ltr">{p.toFixed(0)}%</span>
  </div>;
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  return <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-[2px] flex items-end sm:items-center justify-center p-3" onClick={onClose}>
    <div className="bg-panel border border-line rounded-2xl w-full max-w-lg max-h-[90vh] overflow-y-auto p-5 animate-fadeUp" onClick={e => e.stopPropagation()}>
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
  return <img src={src} alt="QR" className="w-56 h-56 mx-auto rounded-xl bg-white p-2" />;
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
