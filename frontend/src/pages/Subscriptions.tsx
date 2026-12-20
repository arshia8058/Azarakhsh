import { useState } from 'react';
import { api, absUrl, listOf, pick, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, Card, Confirm, CopyBtn, Empty, ErrorBox, Modal, Qr, Spinner, useFetch, errMsg } from '../lib/ui';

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
    <p className="text-sm text-muted">{t('subLinkHint')}</p>
    {actionError && <ErrorBox error={actionError} />}
    <Card className="!p-0 overflow-hidden">
      {subs.length === 0 ? <Empty /> : <div className="overflow-x-auto">
        <table className="w-full text-sm min-w-[680px]">
          <thead><tr className="text-muted text-xs border-b border-line">
            {[t('user'), t('status'), t('link'), t('updated'), t('actions')].map(h =>
              <th key={h} className="p-3 font-medium text-start">{h}</th>)}
          </tr></thead>
          <tbody>{subs.map((s: any) => {
            const id = s.id ?? s.user_id;
            const rawLink = revealed[String(id)] ?? pick(s, 'url', 'link', 'subscription_url');
            const link = rawLink ? absUrl(String(rawLink)) : undefined;
            const status = String(pick(s, 'status', 'state') ?? (s.revoked ? 'revoked' : s.enabled === false ? 'disabled' : 'active'));
            return <tr key={id} className="border-b border-line/60 hover:bg-panel2/60">
              <td className="p-3 font-bold" dir="ltr">{pick(s, 'user_name', 'username', 'name') ?? s.user?.name ?? s.user_id ?? id}</td>
              <td className="p-3"><Badge value={status} /></td>
              <td className="p-3 max-w-[280px]"><span className="text-xs break-all text-muted" dir="ltr">{link ?? t('revealLink')}</span></td>
              <td className="p-3 text-xs text-muted">{fmtDate(pick(s, 'updated_at', 'created_at'), locale)}</td>
              <td className="p-3"><div className="flex flex-wrap gap-1">
                {link && <><CopyBtn text={String(link)} small />
                  <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(String(link))}>{t('qr')}</button></>}
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => run(async () => {
                  const r: any = await api.post(`/subscriptions/${id}/rotate`);
                  const url = pick(r?.data ?? r, 'url', 'link', 'subscription_url', 'token_url');
                  if (url) setRevealed(prev => ({ ...prev, [String(id)]: absUrl(String(url)) }));
                })}>{t('rotate')}</button>
                <button className={`${btnDanger} !px-2.5 !py-1.5 text-xs`}
                  onClick={() => setConfirm({ msg: t('revoke'), fn: async () => { await run(() => api.post(`/subscriptions/${id}/revoke`)); } })}>{t('revoke')}</button>
              </div></td>
            </tr>;
          })}</tbody>
        </table>
      </div>}
    </Card>
    {qr && <Modal title={t('qr')} onClose={() => setQr(null)}><Qr value={qr} />
      <p className="text-xs break-all text-muted mt-4" dir="ltr">{qr}</p></Modal>}
    {confirm && <Confirm message={confirm.msg} onClose={() => setConfirm(null)} onOk={() => confirm.fn()} />}
  </div>;
}
