import { useState } from 'react';
import { api, absUrl, fmtBytes, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, btnPrimary, Card, Confirm, CopyBtn,
         Empty, ErrorBox, input, label, Modal, Qr, Spinner, useFetch, errMsg }
  from '../lib/ui';

/** Sudoku section: its OWN users, separate from main panel users.
 *  Configs go only to Sudoku-capable clients (CMFA/Mihomo, Hiddify,
 *  Sudodroid, ZedSecure, Anywhere, Desktop) — never base64/v2rayNG.
 *  FlClash is unconfirmed (Concord core since 0.9.6). */
export default function Sudoku() {
  const { t, locale } = useI18n();
  const [form, setForm] = useState<any>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<null | { msg: string; fn: () => Promise<void> }>(null);
  const [actionError, setActionError] = useState('');
  const { data, error, loading, reload } = useFetch(async () => api.get('/sudoku-users'));
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const users: any[] = data?.users ?? [];
  const run = async (fn: () => Promise<any>) => {
    setActionError('');
    try { await fn(); await reload(); } catch (e) { setActionError(errMsg(e)); }
  };
  const save = () => run(async () => {
    const body = {
      name: form.name,
      volume_limit_bytes: Math.round((parseFloat(form.volume_gb) || 0) * 1024 ** 3),
      expires_at: form.days ? Math.floor(Date.now() / 1000) + Number(form.days) * 86400
        : (form.id ? undefined : null),
      enabled: form.enabled !== false,
    };
    if (form.id) await api.put(`/sudoku-users/${form.id}`, body);
    else await api.post('/sudoku-users', body);
    setForm(null);
  });
  return <div className="space-y-4">
    <Card>
      <p className="text-sm text-muted leading-relaxed">{t('sudokuSectionHint')}</p>
      <p className="text-sm mt-2">
        {t('status')}: {data?.sudoku_enabled ? t('enabled') : t('disabled')}
        {' · '}{t('port')} {data?.port}
        {' · '}{data?.sudoku_verified ? t('sudokuVerified') : t('sudokuNotVerified')}
      </p>
      {!data?.sudoku_verified && <p className="text-xs text-warning mt-1">{t('sudokuExperimental')}</p>}
      <p className="text-xs text-muted mt-2 leading-relaxed">{t('sudokuClients')}</p>
      <button className={`${btnPrimary} mt-3`} onClick={() => setForm({ name: '', volume_gb: '', days: '', enabled: true })}>
        {t('sudokuNewUser')}</button>
    </Card>
    {actionError && <ErrorBox error={actionError} />}
    {users.length === 0 ? <Card><Empty /></Card> :
      <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-3 sm:gap-4">
        {users.map(u => {
          const link = u.subscription_url ? absUrl(u.subscription_url) : '';
          return <Card key={u.id}>
            <div className="flex items-center gap-2">
              <p className="font-extrabold truncate flex-1" dir="auto">{u.name}</p>
              <Badge value={u.status} />
            </div>
            <p className="text-xs text-muted mt-2">
              {t('usage')}: {fmtBytes(u.used_bytes)}
              {u.volume_limit_bytes > 0 ? ` / ${fmtBytes(u.volume_limit_bytes)}` : ` · ${t('unlimited')}`}
              {' · '}{t('expiry')}: {u.expires_at ? fmtDate(u.expires_at, locale) : t('never')}
            </p>
            {link && <p className="text-[11px] break-all text-faint mt-2" dir="ltr">{link}</p>}
            <div className="flex flex-wrap gap-1.5 mt-3">
              {link && <><CopyBtn text={link} small />
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(link)}>{t('qr')}</button></>}
              <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
                onClick={() => setForm({ id: u.id, name: u.name,
                  volume_gb: u.volume_limit_bytes ? String(u.volume_limit_bytes / 1024 ** 3) : '',
                  days: '', enabled: u.enabled })}>{t('edit')}</button>
              <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
                onClick={() => run(() => api.put(`/sudoku-users/${u.id}`, { enabled: !u.enabled }))}>
                {u.enabled ? t('disable') : t('enable')}</button>
              <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
                onClick={() => run(() => api.post(`/sudoku-users/${u.id}/rotate-token`))}>{t('rotate')}</button>
              <button className={`${btnDanger} !px-2.5 !py-1.5 text-xs`}
                onClick={() => setConfirm({ msg: t('confirm'),
                  fn: async () => { await api.del(`/sudoku-users/${u.id}`); } })}>{t('del')}</button>
            </div>
          </Card>;
        })}
      </div>}
    {form && <Modal title={form.id ? t('edit') : t('sudokuNewUser')} onClose={() => setForm(null)}>
      <div className="space-y-3">
        <div><label className={label}>{t('name')}</label>
          <input className={input} value={form.name}
            onChange={e => setForm({ ...form, name: e.target.value })} /></div>
        <div><label className={label}>{t('volume')} — {t('unlimitedHint')}</label>
          <input className={input} type="number" min="0" value={form.volume_gb}
            onChange={e => setForm({ ...form, volume_gb: e.target.value })} /></div>
        <div><label className={label}>{t('expiry')} ({t('days')}) — {t('expiryHint')}</label>
          <input className={input} type="number" min="0" value={form.days}
            onChange={e => setForm({ ...form, days: e.target.value })} /></div>
        <div className="flex gap-2">
          <button className={btnPrimary} onClick={save}>{t('save')}</button>
          <button className={btnGhost} onClick={() => setForm(null)}>{t('cancel')}</button>
        </div>
      </div>
    </Modal>}
    {qr && <Modal title={t('qr')} onClose={() => setQr(null)}><Qr value={qr} /></Modal>}
    {confirm && <Confirm message={confirm.msg} onClose={() => setConfirm(null)}
      onOk={async () => { const f = confirm.fn; setConfirm(null); await run(f); }} />}
  </div>;
}
