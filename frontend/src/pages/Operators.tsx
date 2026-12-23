import { useState } from 'react';
import { api, listOf, pick, num, fmtBytes, fmtDate, GB } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, btnPrimary, Card, Confirm, Empty, ErrorBox, input, label, Modal, Progress, Spinner, useFetch, errMsg } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const boltBtn = 'bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98]';
const ghostBtn = 'bolt-cut-sm hover:border-accent/60 hover:text-accentText hover:bg-accent/10 hover:shadow-ice active:scale-[.98]';
const dangerBtn = 'bolt-cut-sm active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const fieldBolt = 'bolt-cut-sm bg-ink/70 hover:border-accent/50 focus:!border-accent';

const ROLES = ['owner', 'admin', 'operator', 'viewer'] as const;

function dateInput(v: any): string {
  const n = num(v);
  if (!n) return '';
  return new Date(n * 1000).toISOString().slice(0, 10);
}

function OperatorForm({ initial, onClose, onSaved }: { initial?: any; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const [username, setUsername] = useState(initial?.username ?? '');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState(initial?.role ?? 'operator');
  const [quotaGb, setQuotaGb] = useState(() => {
    const b = num(initial?.quota_volume_bytes);
    return b ? String(+(b / GB).toFixed(2)) : '';
  });
  const [quotaUsers, setQuotaUsers] = useState(() => initial?.quota_users ? String(initial.quota_users) : '');
  const [creditExpiry, setCreditExpiry] = useState(() => dateInput(initial?.credit_expires_at));
  const [enabled, setEnabled] = useState(initial ? initial.enabled !== false : true);
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError('');
    const body: any = {
      username, role, enabled,
      quota_volume_bytes: quotaGb ? Math.round(Number(quotaGb) * GB) : 0,
      quota_users: quotaUsers ? Number(quotaUsers) : 0,
      credit_expires_at: creditExpiry ? new Date(creditExpiry + 'T23:59:59').toISOString() : null,
    };
    if (!initial) body.password = password;
    try {
      if (initial) await api.put(`/operators/${initial.id}`, body);
      else await api.post('/operators', body);
      onSaved(); onClose();
    } catch (err) { setError(errMsg(err)); } finally { setBusy(false); }
  };
  return <Modal title={initial ? t('edit') : t('createOperator')} onClose={onClose}>
    <form onSubmit={submit} className="space-y-4 sm:space-y-5">
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('username')}</label>
          <input className={`${input} ${fieldBolt}`} value={username} onChange={e => setUsername(e.target.value)} required dir="ltr" /></div>
        <div><label className={label}>{t('role')}</label>
          <select className={`${input} ${fieldBolt}`} value={role} onChange={e => setRole(e.target.value)}>
            {ROLES.map(r => <option key={r} value={r}>{t(('role' + r[0].toUpperCase() + r.slice(1)) as any)}</option>)}
          </select></div>
      </div>
      {!initial && <div><label className={label}>{t('password')}</label>
        <input className={`${input} ${fieldBolt}`} type="password" value={password} onChange={e => setPassword(e.target.value)} required dir="ltr" /></div>}
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('quotaVolume')}</label>
          <input className={`${input} ${fieldBolt}`} type="number" min="0" step="any" value={quotaGb} onChange={e => setQuotaGb(e.target.value)} dir="ltr" />
          <p className="text-[11px] text-muted mt-1">{t('unlimitedHint')}</p></div>
        <div><label className={label}>{t('quotaUsers')}</label>
          <input className={`${input} ${fieldBolt}`} type="number" min="0" value={quotaUsers} onChange={e => setQuotaUsers(e.target.value)} dir="ltr" />
          <p className="text-[11px] text-muted mt-1">{t('unlimitedHint')}</p></div>
      </div>
      <div><label className={label}>{t('creditExpiry')}</label>
        <input className={`${input} ${fieldBolt}`} type="date" value={creditExpiry} onChange={e => setCreditExpiry(e.target.value)} dir="ltr" />
        <p className="text-[11px] text-muted mt-1">{t('expiryHint')}</p></div>
      <label className="flex items-center gap-2 text-sm cursor-pointer bg-ink/50 border border-lineSoft hover:border-accent/40 transition bolt-cut-sm px-3 py-2.5">
        <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />{t('enabled')}</label>
      {error && <p className="text-sm text-red-300 bg-red-500/10 border border-red-500/40 bolt-cut-sm px-3 py-2" dir="auto">{error}</p>}
      <div className="flex gap-2 justify-end">
        <button type="button" className={`${btnGhost} ${ghostBtn}`} onClick={onClose}>{t('cancel')}</button>
        <button className={`${btnPrimary} ${boltBtn}`} disabled={busy}>{busy ? '…' : t('save')}</button>
      </div>
    </form>
  </Modal>;
}

function ResetPassword({ operator, onClose }: { operator: any; onClose: () => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState(''); const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  return <Modal title={`${t('resetPassword')}: ${operator.username}`} onClose={onClose}>
    <label className={label}>{t('newPassword')}</label>
    <input className={`${input} ${fieldBolt}`} type="password" value={password} onChange={e => setPassword(e.target.value)} dir="ltr" autoFocus />
    {error && <p className="text-sm text-red-300 mt-3 bg-red-500/10 border border-red-500/40 bolt-cut-sm px-3 py-2" dir="auto">{error}</p>}
    <div className="flex gap-2 justify-end mt-5">
      <button className={`${btnGhost} ${ghostBtn}`} onClick={onClose}>{t('cancel')}</button>
      <button className={`${btnPrimary} ${boltBtn}`} disabled={busy || password.length < 8} onClick={async () => {
        setBusy(true);
        try { await api.post(`/operators/${operator.id}/reset-password`, { password }); onClose(); }
        catch (e) { setError(errMsg(e)); } finally { setBusy(false); }
      }}>{t('apply')}</button>
    </div>
  </Modal>;
}

export default function Operators() {
  const { t, locale } = useI18n();
  const [form, setForm] = useState<null | { operator?: any }>(null);
  const [confirm, setConfirm] = useState<null | { msg: string; fn: () => Promise<void> }>(null);
  const [reset, setReset] = useState<any>(null);
  const [actionError, setActionError] = useState('');
  const { data, error, loading, reload } = useFetch(async () => api.get('/operators'), []);
  const operators = listOf(data);
  const run = async (fn: () => Promise<any>) => {
    setActionError('');
    try { await fn(); await reload(); } catch (e) { setActionError(errMsg(e)); }
  };

  return <div className="space-y-4 sm:space-y-5">
    <div className="flex flex-wrap gap-2 items-center">
      <button className={`${btnPrimary} ${boltBtn} ms-auto max-sm:w-full`} onClick={() => setForm({})}>⚡ + {t('createOperator')}</button>
    </div>
    {actionError && <ErrorBox error={actionError} />}
    <Card className={`${cardBolt} !p-0 overflow-hidden`}>
      {loading ? <Spinner /> : error ? <div className="p-4"><ErrorBox error={error} onRetry={reload} /></div>
      : operators.length === 0 ? <Empty /> :
        <div className="overflow-x-auto">
          <table className="w-full text-sm min-w-[820px]">
            <thead><tr className="text-muted text-xs border-b border-line bg-ink/60 text-start">
              {[t('username'), t('role'), t('status'), t('userCount'), t('allocated'), t('usage'), t('creditExpiry'), t('actions')].map(h =>
                <th key={h} className="p-3 font-medium text-start">{h}</th>)}
            </tr></thead>
            <tbody>{operators.map((o: any) => {
              const quota = num(o.quota_volume_bytes), alloc = num(o.allocated_volume_bytes) ?? 0;
              return <tr key={o.id} className="border-b border-lineSoft hover:bg-accent/10 transition">
                <td className="p-3 font-extrabold text-text" dir="ltr"><span aria-hidden className="text-primaryText">⚡ </span>{o.username}</td>
                <td className="p-3"><Badge value={String(o.role)} /></td>
                <td className="p-3"><Badge value={o.enabled ? 'enabled' : 'disabled'} /></td>
                <td className="p-3 tabular-nums" dir="ltr">
                  {(num(o.user_count) ?? 0).toLocaleString(locale)}
                  {num(o.quota_users) ? ` / ${num(o.quota_users)!.toLocaleString(locale)}` : ''}</td>
                <td className="p-3 min-w-[170px]">
                  <div className="text-xs mb-1 tabular-nums" dir="ltr">
                    {fmtBytes(alloc, locale)} / {quota ? fmtBytes(quota, locale) : t('unlimited')}</div>
                  {quota ? <Progress percent={(alloc / quota) * 100} /> : null}
                </td>
                <td className="p-3 text-xs tabular-nums" dir="ltr">{fmtBytes(num(o.used_volume_bytes), locale)}</td>
                <td className="p-3 text-xs">{pick(o, 'credit_expires_at') ? fmtDate(o.credit_expires_at, locale) : t('never')}</td>
                <td className="p-3"><div className="flex flex-wrap gap-1">
                  <button className={`${btnGhost} ${ghostBtn} !px-2 !py-1 text-xs`} onClick={() => setForm({ operator: o })}>{t('edit')}</button>
                  {o.enabled
                    ? <button className={`${btnGhost} ${ghostBtn} !px-2 !py-1 text-xs`} onClick={() => run(() => api.post(`/operators/${o.id}/disable`))}>{t('disable')}</button>
                    : <button className={`${btnGhost} ${ghostBtn} !px-2 !py-1 text-xs !text-primaryText`} onClick={() => run(() => api.post(`/operators/${o.id}/enable`))}>{t('enable')}</button>}
                  <button className={`${btnGhost} ${ghostBtn} !px-2 !py-1 text-xs`} onClick={() => setReset(o)}>{t('resetPassword')}</button>
                  <button className={`${btnDanger} ${dangerBtn} !px-2 !py-1 text-xs`}
                    onClick={() => setConfirm({ msg: `${t('del')}: ${o.username}`, fn: async () => run(() => api.del(`/operators/${o.id}`)) })}>{t('del')}</button>
                </div></td>
              </tr>;
            })}</tbody>
          </table>
        </div>}
    </Card>
    {form && <OperatorForm initial={form.operator} onClose={() => setForm(null)} onSaved={reload} />}
    {confirm && <Confirm message={confirm.msg} onClose={() => setConfirm(null)} onOk={() => confirm.fn()} />}
    {reset && <ResetPassword operator={reset} onClose={() => setReset(null)} />}
  </div>;
}
