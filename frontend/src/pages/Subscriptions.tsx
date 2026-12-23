import { useState } from 'react';
import { api, absUrl, listOf, pick, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, Card, Confirm, CopyBtn, Empty, ErrorBox, Modal, Qr, Spinner, useFetch, errMsg } from '../lib/ui';

function Bolt({ className = 'w-4 h-4' }: { className?: string }) {
  return <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden className={className}>
    <path d="M13.2 2 4.6 13.4h5L8.4 22l8.9-11.7h-5.1L13.2 2Z" /></svg>;
}

export default function Subscriptions() {
  const { t, locale } = useI18n();
  const [qr, setQr] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<null | { msg: string; fn: () => Promise<void> }>(null);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [actionError, setActionError] = useState('');
  const { data, error, loading, reload } = useFetch(async () => listOf(await api.get('/subscriptions')));
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const subs = data ?? [];
  const run = async (fn: () => Promise<any>) => {
    setActionError('');
    try { const r = await fn(); await reload(); return r; } catch (e) { setActionError(errMsg(e)); }
  };
  return <div className="space-y-4">
    <div className="relative overflow-hidden rounded-3xl border border-line bg-gradient-to-bl from-panel2 via-panel to-ink shadow-card px-4 sm:px-5 py-4 animate-fadeUp">
      <span aria-hidden className="absolute inset-0 storm-lines pointer-events-none" />
<span aria-hidden className="absolute -top-8 start-16 w-32 h-32 rounded-full bg-primary/10 blur-3xl pointer-events-none" />
      <span aria-hidden className="absolute top-0 end-0 text-primary/10 pointer-events-none"><Bolt className="w-20 h-20 -rotate-12 translate-x-4 -translate-y-3" /></span>
      <p className="relative flex gap-2.5 text-sm text-muted leading-relaxed max-w-3xl">
        <span className="text-primary shrink-0 mt-1"><Bolt className="w-4 h-4" /></span>{t('subLinkHint')}</p>
    </div>
    {actionError && <ErrorBox error={actionError} />}
    {subs.length === 0
      ? <Card><Empty /></Card>
      : <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-3 sm:gap-4">{subs.map((s: any) => {
            const id = s.id ?? s.user_id;
            const rawLink = revealed[String(id)] ?? pick(s, 'url', 'link', 'subscription_url');
            const link = rawLink ? absUrl(String(rawLink)) : undefined;
            const status = String(pick(s, 'status', 'state') ?? (s.revoked ? 'revoked' : s.enabled === false ? 'disabled' : 'active'));
            const uname = pick(s, 'user_name', 'username', 'name') ?? s.user?.name ?? s.user_id ?? id;
            return <article key={id} className="relative overflow-hidden flex flex-col rounded-3xl border border-lineSoft hover:border-line bg-gradient-to-bl from-panel2/80 via-panel to-ink shadow-card p-4 transition animate-fadeUp">
              <span aria-hidden className={`absolute top-0 start-0 h-[3px] w-16 ${status === 'active' ? 'bg-primary shadow-glow' : 'bg-line'}`} />
              <div className="flex items-center gap-3 min-w-0">
                <span aria-hidden className={`bolt-cut grid place-items-center w-11 h-11 shrink-0 text-lg font-black ${status === 'active' ? 'bg-bolt text-ink shadow-glow' : 'bg-panel2 border border-line text-faint'}`}>
                  {String(uname).slice(0, 1).toUpperCase()}</span>
                <div className="min-w-0 flex-1">
                  <p className="font-extrabold truncate" dir="ltr">{uname}</p>
                  <p className="text-[11px] text-faint tabular-nums">{t('updated')}: {fmtDate(pick(s, 'updated_at', 'created_at'), locale)}</p>
                </div>
                <Badge value={status} />
              </div>
              <div className={`mt-3.5 flex-1 rounded-2xl border px-3 py-2.5 ${link ? 'bg-ink/80 border-lineSoft' : 'border-dashed border-line bg-ink/30'}`}>
                <p className="text-[10.5px] font-extrabold text-faint mb-1">{t('link')}</p>
                <p className={`text-xs break-all leading-relaxed ${link ? 'text-muted' : 'text-faint'}`} dir={link ? 'ltr' : 'auto'}>{link ?? t('revealLink')}</p>
              </div>
              <div className="flex flex-wrap gap-1.5 mt-3.5 pt-3.5 border-t border-lineSoft">
                {link && <><CopyBtn text={String(link)} small />
                  <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(String(link))}>{t('qr')}</button></>}
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => run(async () => {
                  const r: any = await api.post(`/subscriptions/${id}/rotate`);
                  const url = pick(r?.data ?? r, 'url', 'link', 'subscription_url', 'token_url');
                  if (url) setRevealed(prev => ({ ...prev, [String(id)]: absUrl(String(url)) }));
                })}>{t('rotate')}</button>
                <button className={`${btnDanger} !px-2.5 !py-1.5 text-xs`}
                  onClick={() => setConfirm({ msg: t('revoke'), fn: async () => { await run(() => api.post(`/subscriptions/${id}/revoke`)); } })}>{t('revoke')}</button>
              </div>
            </article>;
          })}</div>}
    {qr && <Modal title={t('qr')} onClose={() => setQr(null)}>
      <div className="rounded-3xl border border-primary/30 bg-ink/50 py-5 px-3">
        <Qr value={qr} />
        <p className="text-xs break-all text-muted mt-4 leading-relaxed" dir="ltr">{qr}</p>
      </div></Modal>}
    {confirm && <Confirm message={confirm.msg} onClose={() => setConfirm(null)} onOk={() => confirm.fn()} />}
  </div>;
}
