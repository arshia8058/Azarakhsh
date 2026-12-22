import { useEffect, useState } from 'react';
import { api, unwrap, listOf, pick, num, fmtBytes, fmtDate, GB } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { PROTOCOLS, protoName } from '../lib/protocols';
import { Badge, btnDanger, btnGhost, btnPrimary, Card, Confirm, Empty, ErrorBox, input, label, Modal, Progress, Spinner, useFetch, errMsg, FreshnessBanner } from '../lib/ui';

const PER_PAGE = 20;
export const userStatus = (u: any): string => {
  const s = pick(u, 'status', 'state');
  if (s) return String(s);
  if (u.enabled === false || u.disabled) return 'disabled';
  const exp = pick(u, 'expires_at', 'expiry', 'expire_at');
  if (exp && new Date(exp).getTime() < Date.now()) return 'expired';
  return 'active';
};
export const usedBytes = (u: any) => pick(u, 'used_bytes', 'usage_bytes', 'traffic_used_bytes', 'used');
export const limitBytes = (u: any) => pick(u, 'volume_bytes', 'limit_bytes', 'quota_bytes', 'total_bytes');

const dateInput = (v: any): string => {
  const n = num(v);
  if (n) return new Date((n < 1e12 ? n * 1000 : n)).toISOString().slice(0, 10);
  return v ? String(v).slice(0, 10) : '';
};

function UserForm({ initial, onClose, onSaved }: { initial?: any; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const [name, setName] = useState(initial?.name ?? initial?.username ?? '');
  const [volumeGb, setVolumeGb] = useState(() => { const b = num(limitBytes(initial ?? {})); return b ? String(+(b / GB).toFixed(2)) : ''; });
  const [days, setDays] = useState('');
  const [expiry, setExpiry] = useState(() => dateInput(pick(initial ?? {}, 'expires_at', 'expiry')));
  const [startAt, setStartAt] = useState(() => dateInput(initial?.start_at));
  const [deviceLimit, setDeviceLimit] = useState(() => initial?.device_limit ? String(initial.device_limit) : '');
  const [speedUp, setSpeedUp] = useState(() => initial?.speed_limit_up_mbps ? String(initial.speed_limit_up_mbps) : '');
  const [speedDown, setSpeedDown] = useState(() => initial?.speed_limit_down_mbps ? String(initial.speed_limit_down_mbps) : '');
  const [expiryMessage, setExpiryMessage] = useState(initial?.expiry_message ?? '');
  const [note, setNote] = useState(initial?.note ?? '');
  const [enabled, setEnabled] = useState(initial ? userStatus(initial) !== 'disabled' : true);
  const [protos, setProtos] = useState<string[]>(() => {
    const p = initial?.protocols;
    if (Array.isArray(p)) return p
      .filter((x: any) => typeof x === 'string' || x.enabled !== false)
      .map((x: any) => String(typeof x === 'string' ? x : x.id ?? x.protocol).toLowerCase());
    // Sudoku is experimental and opt-in: never pre-checked for a new user.
    return PROTOCOLS.filter(p => p.id !== 'sudoku').map(p => p.id);
  });
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  const [inbounds, setInbounds] = useState<any[]>([]);
  const [ibSel, setIbSel] = useState<number[] | null>(
    Array.isArray(initial?.inbound_ids) ? initial.inbound_ids : null);
  useEffect(() => {
    api.get('/inbounds')
      .then((d: any) => setInbounds(listOf(d).filter((i: any) => i.enabled)))
      .catch(() => setInbounds([]));
  }, []);
  const ibChecked = (id: number) => ibSel === null || ibSel.includes(id);
  const toggleIb = (id: number, on: boolean) => {
    const all = inbounds.map((i: any) => i.id);
    const cur = ibSel === null ? all : ibSel;
    const next = on ? [...new Set([...cur, id])] : cur.filter(x => x !== id);
    setIbSel(next.length === all.length ? null : next);
  };
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError('');
    const body: any = {
      name, username: name, note, enabled, protocols: protos,
      volume_bytes: volumeGb ? Math.round(Number(volumeGb) * GB) : 0,
      expires_at: expiry ? new Date(expiry + 'T23:59:59').toISOString() : null,
      start_at: startAt ? new Date(startAt + 'T00:00:00').toISOString() : null,
      device_limit: deviceLimit ? Number(deviceLimit) : 0,
      speed_limit_up_mbps: speedUp ? Number(speedUp) : 0,
      speed_limit_down_mbps: speedDown ? Number(speedDown) : 0,
      expiry_message: expiryMessage,
      inbound_ids: ibSel,
    };
    if (!initial && days) body.duration_days = Number(days);
    try {
      if (initial) await api.put(`/users/${initial.id}`, body);
      else await api.post('/users', body);
      onSaved(); onClose();
    } catch (err) { setError(errMsg(err)); } finally { setBusy(false); }
  };
  return <Modal title={initial ? t('edit') : t('createUser')} onClose={onClose}>
    <form onSubmit={submit} className="space-y-4">
      <div><label className={label}>{t('name')}</label>
        <input className={input} value={name} onChange={e => setName(e.target.value)} required dir="ltr" /></div>
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('volume')}</label>
          <input className={input} type="number" min="0" step="any" value={volumeGb} onChange={e => setVolumeGb(e.target.value)} dir="ltr" />
          <p className="text-[11px] text-muted mt-1">{t('unlimitedHint')}</p></div>
        {!initial
          ? <div><label className={label}>{t('expiry')} ({t('days')})</label>
              <input className={input} type="number" min="0" value={days} onChange={e => setDays(e.target.value)} dir="ltr" />
              <p className="text-[11px] text-muted mt-1">{t('expiryHint')}</p></div>
          : <div><label className={label}>{t('expiry')}</label>
              <input className={input} type="date" value={expiry} onChange={e => setExpiry(e.target.value)} dir="ltr" /></div>}
      </div>
      <div><label className={label}>{t('protocol')}</label>
        <div className="flex flex-wrap gap-2">{PROTOCOLS.map(p =>
          <label key={p.id} className={`flex items-center gap-1.5 border rounded-md px-2.5 py-1.5 text-xs cursor-pointer transition ${protos.includes(p.id) ? 'border-primary/60 text-primaryText bg-primary/10' : 'border-line text-muted'}`}>
            <input type="checkbox" className="!w-3.5 !h-3.5" checked={protos.includes(p.id)}
              onChange={e => setProtos(e.target.checked ? [...protos, p.id] : protos.filter(x => x !== p.id))} />
            <span dir="ltr">{p.name}{p.id === 'sudoku' ? ' (experimental)' : ''}</span></label>)}</div>
        <p className="text-[11px] text-amber-300 mt-1">{t('sudokuExperimental')}</p></div>
      {inbounds.length > 0 && <div><label className={label}>{t('userInbounds')}</label>
        <div className="flex flex-wrap gap-2">{inbounds.map((ib: any) =>
          <label key={ib.id} className={`flex items-center gap-1.5 border rounded-md px-2.5 py-1.5 text-xs cursor-pointer transition ${ibChecked(ib.id) ? 'border-primary/60 text-primaryText bg-primary/10' : 'border-line text-muted'}`}>
            <input type="checkbox" className="!w-3.5 !h-3.5" checked={ibChecked(ib.id)}
              onChange={e => toggleIb(ib.id, e.target.checked)} />
            <span dir="ltr">{ib.tag} · {ib.protocol} · {ib.port}</span></label>)}</div>
        <p className="text-[11px] text-muted mt-1">{t('userInboundsHint')}</p></div>}
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('startAt')}</label>
          <input className={input} type="date" value={startAt} onChange={e => setStartAt(e.target.value)} dir="ltr" /></div>
        <div><label className={label}>{t('deviceLimit')}</label>
          <input className={input} type="number" min="0" value={deviceLimit} onChange={e => setDeviceLimit(e.target.value)} dir="ltr" />
          <p className="text-[11px] text-muted mt-1">{t('unlimitedHint')}</p></div>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('speedLimitUp')}</label>
          <input className={input} type="number" min="0" step="any" value={speedUp} onChange={e => setSpeedUp(e.target.value)} dir="ltr" /></div>
        <div><label className={label}>{t('speedLimitDown')}</label>
          <input className={input} type="number" min="0" step="any" value={speedDown} onChange={e => setSpeedDown(e.target.value)} dir="ltr" /></div>
      </div>
      <p className="text-[11px] text-muted -mt-2">{t('speedHint')}</p>
      {initial && (initial.speed_limit_up_kbps || initial.speed_limit_down_kbps) ? (
        <p className={`text-xs ${initial.speed_enforcement === 'active' ? 'text-success' : 'text-amber-300'}`}>
          {initial.speed_enforcement === 'active' ? t('speedEnforced')
            : initial.speed_enforcement === 'not_enforced' ? t('speedNotEnforced') : t('speedUnknown')}</p>) : null}
      <div><label className={label}>{t('expiryMessage')}</label>
        <input className={input} value={expiryMessage} onChange={e => setExpiryMessage(e.target.value)} maxLength={500} /></div>
      <div><label className={label}>{t('note')}</label>
        <input className={input} value={note} maxLength={1000} onChange={e => setNote(e.target.value)} /></div>
      <label className="flex items-center gap-2 text-sm cursor-pointer">
        <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />{t('enabled')}</label>
      {error && <p className="text-sm text-red-300">{error}</p>}
      <div className="flex gap-2 justify-end">
        <button type="button" className={btnGhost} onClick={onClose}>{t('cancel')}</button>
        <button className={btnPrimary} disabled={busy}>{busy ? '…' : t('save')}</button>
      </div>
    </form>
  </Modal>;
}

function AmountModal({ title, unit, onClose, onOk }: { title: string; unit: string; onClose: () => void; onOk: (n: number) => Promise<void> }) {
  const { t } = useI18n(); const [v, setV] = useState(''); const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  return <Modal title={title} onClose={onClose}>
    <label className={label}>{title} ({unit})</label>
    <input className={input} type="number" min="0" step="any" value={v} onChange={e => setV(e.target.value)} dir="ltr" autoFocus />
    {error && <p className="text-sm text-red-300 mt-3">{error}</p>}
    <div className="flex gap-2 justify-end mt-5">
      <button className={btnGhost} onClick={onClose}>{t('cancel')}</button>
      <button className={btnPrimary} disabled={busy || !v} onClick={async () => {
        setBusy(true); try { await onOk(Number(v)); onClose(); } catch (e) { setError(errMsg(e)); } finally { setBusy(false); }
      }}>{t('apply')}</button>
    </div>
  </Modal>;
}

export default function Users({ openUser, role = 'owner' }: { openUser: (id: string | number) => void; role?: string }) {
  const readOnly = role === 'viewer';
  const isFull = role === 'owner' || role === 'admin';
  const { t, locale } = useI18n();
  const [search, setSearch] = useState(''); const [status, setStatus] = useState('all'); const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<Set<any>>(new Set());
  const [form, setForm] = useState<null | { user?: any }>(null);
  const [confirm, setConfirm] = useState<null | { msg: string; fn: () => Promise<void> }>(null);
  const [amount, setAmount] = useState<null | { title: string; unit: string; fn: (n: number) => Promise<void> }>(null);
  const [bulkAction, setBulkAction] = useState('enable');
  const [actionError, setActionError] = useState('');

  const { data, error, loading, reload } = useFetch(async () => {
    const q = new URLSearchParams({ page: String(page), per_page: String(PER_PAGE) });
    if (search) q.set('search', search);
    if (status !== 'all') q.set('status', status);
    return api.get(`/users?${q}`);
  }, [page, status, search], 30000);
  const users = listOf(data);
  const total = num(pick(unwrap(data ?? {}), 'total', 'total_count', 'count')) ?? users.length;
  const pages = Math.max(1, Math.ceil(total / PER_PAGE));
  const run = async (fn: () => Promise<any>) => {
    setActionError('');
    try { await fn(); await reload(); } catch (e) { setActionError(errMsg(e)); }
  };
  const toggle = (id: any) => setSelected(s => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; });
  const bulk = () => {
    const ids = [...selected];
    if (bulkAction === 'extend') return setAmount({ title: t('extend'), unit: t('days'), fn: async n => { await run(() => api.post('/users/bulk', { ids, action: 'extend', days: n })); setSelected(new Set()); } });
    if (bulkAction === 'add-volume') return setAmount({ title: t('addVolume'), unit: 'GB', fn: async n => { await run(() => api.post('/users/bulk', { ids, action: 'add_volume', volume_bytes: Math.round(n * GB) })); setSelected(new Set()); } });
    if (bulkAction === 'delete') return setConfirm({ msg: `${t('del')} (${ids.length})`, fn: async () => { await run(() => api.post('/users/bulk', { ids, action: 'delete' })); setSelected(new Set()); } });
    run(async () => { await api.post('/users/bulk', { ids, action: bulkAction }); setSelected(new Set()); });
  };

  return <div className="space-y-4">
    <FreshnessBanner data={unwrap(data ?? {})} />
    <div className="flex flex-wrap gap-2 items-center">
      <input className={`${input} !w-auto flex-1 min-w-[180px]`} placeholder={t('search')} value={search}
        onChange={e => { setSearch(e.target.value); setPage(1); }} />
      <select className={`${input} !w-auto`} value={status} onChange={e => { setStatus(e.target.value); setPage(1); }}>
        <option value="all">{t('all')}</option><option value="active">{t('active')}</option>
        <option value="not_started">{t('notStarted')}</option>
        <option value="disabled">{t('disabled')}</option><option value="expired">{t('expired')}</option>
        <option value="volume_exceeded">{t('volumeExceeded')}</option>
      </select>
      <button className={btnGhost} onClick={async () => {
        try {
          const res = await fetch('/api/users/export.csv', { credentials: 'include' });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const url = URL.createObjectURL(await res.blob());
          const a = document.createElement('a'); a.href = url; a.download = 'vireon-users.csv'; a.click();
          URL.revokeObjectURL(url);
        } catch (e) { setActionError(errMsg(e)); }
      }}>{t('exportCsv')}</button>
      {isFull && <button className={btnGhost} onClick={() => run(() => api.post('/users/maintenance'))}>{t('maintenance')}</button>}
      {!readOnly && <button className={btnPrimary} onClick={() => setForm({})}>+ {t('createUser')}</button>}
    </div>

    {!readOnly && selected.size > 0 && <Card className="flex flex-wrap items-center gap-2 !py-3">
      <span className="text-sm text-muted">{selected.size.toLocaleString(locale)} {t('selected')}</span>
      <select className={`${input} !w-auto !py-1.5`} value={bulkAction} onChange={e => setBulkAction(e.target.value)}>
        <option value="enable">{t('enable')}</option><option value="disable">{t('disable')}</option>
        <option value="extend">{t('extend')}</option><option value="add-volume">{t('addVolume')}</option>
        <option value="reset_usage">{t('resetUsage')}</option><option value="delete">{t('del')}</option>
      </select>
      <button className={btnPrimary} onClick={bulk}>{t('apply')}</button>
      <button className={btnGhost} onClick={() => setSelected(new Set())}>{t('cancel')}</button>
    </Card>}
    {actionError && <ErrorBox error={actionError} />}

    <Card className="!p-0 overflow-hidden">
      {loading ? <Spinner /> : error ? <div className="p-4"><ErrorBox error={error} onRetry={reload} /></div>
      : users.length === 0 ? <Empty /> : <>
        <div className="overflow-x-auto">
          <table className="w-full text-sm min-w-[760px]">
            <thead><tr className="text-muted text-xs border-b border-line text-start">
              {!readOnly && <th className="p-3"><input type="checkbox" checked={users.every((u: any) => selected.has(u.id))}
                onChange={e => setSelected(e.target.checked ? new Set(users.map((u: any) => u.id)) : new Set())} /></th>}
              {[t('name'), t('status'), t('usage'), t('expiry'), t('created'), t('actions')].map(h =>
                <th key={h} className="p-3 font-medium text-start">{h}</th>)}
            </tr></thead>
            <tbody>{users.map((u: any) => {
              const used = num(usedBytes(u)), lim = num(limitBytes(u));
              const st = userStatus(u);
              return <tr key={u.id} className="border-b border-line/60 hover:bg-panel2/60 transition">
                {!readOnly && <td className="p-3"><input type="checkbox" checked={selected.has(u.id)} onChange={() => toggle(u.id)} /></td>}
                <td className="p-3">
                  <button className="font-bold text-slate-100 hover:text-primaryText" dir="ltr" onClick={() => openUser(u.id)}>{u.name ?? u.username ?? u.id}</button>
                  {Array.isArray(u.protocols) && <div className="text-[11px] text-muted" dir="ltr">
                    {u.protocols.map((p: any) => protoName(String(typeof p === 'string' ? p : p.id ?? p.protocol))).join(' · ')}</div>}
                </td>
                <td className="p-3"><div className="flex flex-wrap gap-1"><Badge value={st} /><Badge value={u.online ? 'online' : 'offline'} />
                  {u.disconnect_failed > 0 && <Badge value="failed" />}
                  {u.disconnect_pending > 0 && <Badge value="pending" />}</div></td>
                <td className="p-3 min-w-[170px]">
                  <div className="text-xs mb-1 tabular-nums" dir="ltr">{fmtBytes(used, locale)} / {lim ? fmtBytes(lim, locale) : t('unlimited')}</div>
                  {lim ? <Progress percent={used !== null ? (used / lim) * 100 : null} /> : null}
                  {(u.speed_limit_up_kbps || u.speed_limit_down_kbps) ? (
                    <div className={`text-[11px] mt-1 ${u.speed_enforcement === 'active' ? 'text-muted' : 'text-amber-300'}`} dir="ltr">
                      ↑{u.speed_limit_up_mbps || '∞'} ↓{u.speed_limit_down_mbps || '∞'} Mbps
                      {u.speed_enforcement !== 'active' ? ` · ${u.speed_enforcement === 'not_enforced' ? t('speedNotEnforced') : t('speedUnknown')}` : ''}
                    </div>) : null}
                </td>
                <td className="p-3 text-xs">{pick(u, 'expires_at', 'expiry') ? fmtDate(pick(u, 'expires_at', 'expiry'), locale) : t('never')}</td>
                <td className="p-3 text-xs text-muted">{fmtDate(pick(u, 'created_at'), locale)}</td>
                <td className="p-3"><div className="flex flex-wrap gap-1">
                  <button className={`${btnGhost} !px-2 !py-1 text-xs`} onClick={() => openUser(u.id)}>{t('detail')}</button>
                  {!readOnly && <>
                  <button className={`${btnGhost} !px-2 !py-1 text-xs`} onClick={() => setForm({ user: u })}>{t('edit')}</button>
                  {st === 'disabled'
                    ? <button className={`${btnGhost} !px-2 !py-1 text-xs !text-primaryText`} onClick={() => run(() => api.post(`/users/${u.id}/enable`))}>{t('enable')}</button>
                    : <button className={`${btnGhost} !px-2 !py-1 text-xs`} onClick={() => run(() => api.post(`/users/${u.id}/disable`))}>{t('disable')}</button>}
                  <button className={`${btnGhost} !px-2 !py-1 text-xs`} onClick={() => setAmount({ title: t('extend'), unit: t('days'), fn: async n => run(() => api.post(`/users/${u.id}/extend`, { days: n })) })}>{t('extend')}</button>
                  <button className={`${btnGhost} !px-2 !py-1 text-xs`} onClick={() => setAmount({ title: t('addVolume'), unit: 'GB', fn: async n => run(() => api.post(`/users/${u.id}/add-volume`, { volume_bytes: Math.round(n * GB) })) })}>{t('addVolume')}</button>
                  <button className={`${btnGhost} !px-2 !py-1 text-xs`} onClick={() => setConfirm({ msg: t('resetUsage'), fn: async () => run(() => api.post(`/users/${u.id}/reset-usage`)) })}>{t('resetUsage')}</button>
                  <button className={`${btnDanger} !px-2 !py-1 text-xs`} onClick={() => setConfirm({ msg: `${t('del')}: ${u.name ?? u.username ?? u.id}`, fn: async () => run(() => api.del(`/users/${u.id}`)) })}>{t('del')}</button>
                  </>}
                </div></td>
              </tr>;
            })}</tbody>
          </table>
        </div>
        <div className="flex items-center justify-between p-3 text-sm">
          <span className="text-muted">{t('page')} {page.toLocaleString(locale)} {t('of')} {pages.toLocaleString(locale)} · {total.toLocaleString(locale)} {t('users')}</span>
          <div className="flex gap-2">
            <button className={btnGhost} disabled={page <= 1} onClick={() => setPage(page - 1)}>{t('prev')}</button>
            <button className={btnGhost} disabled={page >= pages} onClick={() => setPage(page + 1)}>{t('next')}</button>
          </div>
        </div>
      </>}
    </Card>

    {form && <UserForm initial={form.user} onClose={() => setForm(null)} onSaved={reload} />}
    {confirm && <Confirm message={confirm.msg} onClose={() => setConfirm(null)} onOk={() => confirm.fn()} />}
    {amount && <AmountModal title={amount.title} unit={amount.unit} onClose={() => setAmount(null)} onOk={amount.fn} />}
  </div>;
}
