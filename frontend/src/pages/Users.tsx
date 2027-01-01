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

function Bolt({ className = 'w-4 h-4' }: { className?: string }) {
  return <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden className={className}>
    <path d="M13.2 2 4.6 13.4h5L8.4 22l8.9-11.7h-5.1L13.2 2Z" /></svg>;
}
const chipCls = (on: boolean) =>
  `flex items-center gap-1.5 border px-2.5 py-1.5 text-xs font-semibold cursor-pointer transition select-none ${on
    ? 'border-primary/70 text-primaryText bg-primary/10 shadow-[inset_0_0_0_1px_rgba(255,178,36,.25)]'
    : 'border-line text-muted bg-panel2/50 hover:border-faint hover:text-text'}`;
function FormSection({ title, children }: { title: string; children: React.ReactNode }) {
  return <fieldset className="rounded-2xl border border-lineSoft bg-ink/30 p-3.5 space-y-3.5 min-w-0">
    <legend className="px-1.5 text-[11.5px] font-extrabold text-accentText">
      <span className="inline-flex items-center gap-1.5"><Bolt className="w-3 h-3 text-primary" />{title}</span>
    </legend>{children}</fieldset>;
}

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
  // Sponsored-channel opt-in: default checked (existing behaviour).
  const [sponsorEnabled, setSponsorEnabled] = useState(initial ? initial.sponsor_enabled !== false : true);
  const [connectionRoute, setConnectionRoute] = useState(initial?.connection_route ?? 'all');
  const [protos, setProtos] = useState<string[]>(() => {
    const p = initial?.protocols;
    if (Array.isArray(p)) return p
      .filter((x: any) => typeof x === 'string' || x.enabled !== false)
      .map((x: any) => String(typeof x === 'string' ? x : x.id ?? x.protocol).toLowerCase());
    // Sudoku + Hysteria2 are gated/opt-in: never pre-checked.
    return PROTOCOLS.filter(p => p.id !== 'sudoku' && p.id !== 'hysteria2').map(p => p.id);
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
    e.preventDefault(); setError('');
    // Client-side mirror of backend validation with a clear message:
    // device_limit is a simultaneous-device COUNT (0/empty =
    // unlimited), not a device/protocol compatibility setting. A
    // fractional/NaN value used to reach the API as 1.5/null and
    // fail with an opaque error.
    const dl = deviceLimit.trim() === '' ? 0 : Number(deviceLimit);
    if (!Number.isInteger(dl) || dl < 0 || dl > 10000) {
      setError(t('deviceLimitInvalid')); return;
    }
    for (const [v, msg] of [[volumeGb, t('volumeInvalid')],
                            [speedUp, t('speedInvalid')],
                            [speedDown, t('speedInvalid')]] as const) {
      if (v.trim() !== '' && (!Number.isFinite(Number(v)) || Number(v) < 0)) {
        setError(msg); return;
      }
    }
    setBusy(true);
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
      sponsor_enabled: sponsorEnabled, connection_route: connectionRoute,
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
      <FormSection title={t('general')}>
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
      </FormSection>
      <FormSection title="مسیر اتصال (Connection Route)">
        <div className="flex flex-wrap gap-2">
          {[['cdn','فقط CDN'],['direct','فقط Direct'],['all','همه مسیرها (All)']].map(([v,l]) =>
            <label key={v} className={`bolt-cut-sm ${chipCls(connectionRoute===v)}`}>
              <input type="radio" name="connection_route" checked={connectionRoute===v} onChange={()=>setConnectionRoute(v)} />{l}</label>)}
        </div>
        <p className="text-[11px] text-muted">پروکسی تلگرام و پروتکل‌های UDP فقط Direct هستند؛ CDN آروان آن‌ها را عبور نمی‌دهد.</p>
      </FormSection>
      <FormSection title={t('protocol')}>
      <div><label className={label}>{t('protocol')}</label>
        <div className="flex flex-wrap gap-2">{PROTOCOLS.map(p =>
          <label key={p.id} className={`bolt-cut-sm ${chipCls(protos.includes(p.id))}`}>
            <input type="checkbox" className="!w-3.5 !h-3.5" checked={protos.includes(p.id)}
              onChange={e => setProtos(e.target.checked ? [...protos, p.id] : protos.filter(x => x !== p.id))} />
            <span dir="ltr">{p.name}{(p.id === 'sudoku' || p.id === 'hysteria2') ? ' (experimental)' : ''}</span></label>)}</div>
        <p className="text-[11px] text-warning mt-1">{t('sudokuExperimental')}</p>
        <p className="text-[11px] text-warning mt-1">{t('hy2Experimental')}</p></div>
      {inbounds.length > 0 && <div><label className={label}>{t('userInbounds')}</label>
        <div className="flex flex-wrap gap-2">{inbounds.map((ib: any) =>
          <label key={ib.id} className={`bolt-cut-sm ${chipCls(ibChecked(ib.id))}`}>
            <input type="checkbox" className="!w-3.5 !h-3.5" checked={ibChecked(ib.id)}
              onChange={e => toggleIb(ib.id, e.target.checked)} />
            <span dir="ltr">{ib.tag} · {ib.protocol} · {ib.port}</span></label>)}</div>
        <p className="text-[11px] text-muted mt-1">{t('userInboundsHint')}</p></div>}
      </FormSection>
      <FormSection title={t('subscriptionInfo')}>
      <div className="grid grid-cols-2 gap-3">
        <div><label className={label}>{t('startAt')}</label>
          <input className={input} type="date" value={startAt} onChange={e => setStartAt(e.target.value)} dir="ltr" /></div>
        <div><label className={label}>{t('deviceLimit')}</label>
          <input className={input} type="number" min="0" max="10000" step="1" value={deviceLimit} onChange={e => setDeviceLimit(e.target.value)} dir="ltr" />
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
        <p className={`text-xs ${initial.speed_enforcement === 'active' ? 'text-success' : 'text-warning'}`}>
          {initial.speed_enforcement === 'active' ? t('speedEnforced')
            : initial.speed_enforcement === 'not_enforced' ? t('speedNotEnforced') : t('speedUnknown')}</p>) : null}
      <div><label className={label}>{t('expiryMessage')}</label>
        <input className={input} value={expiryMessage} onChange={e => setExpiryMessage(e.target.value)} maxLength={500} /></div>
      <div><label className={label}>{t('note')}</label>
        <input className={input} value={note} maxLength={1000} onChange={e => setNote(e.target.value)} /></div>
      </FormSection>
      <label className={`flex items-center justify-between gap-2 text-sm font-bold cursor-pointer rounded-2xl border px-4 py-3 transition ${enabled ? 'border-success/50 bg-success/10 text-success' : 'border-line bg-panel2/50 text-muted'}`}>
        {t('enabled')}
        <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} /></label>
      <div>
        <label className={`flex items-center justify-between gap-2 text-sm font-bold cursor-pointer rounded-2xl border px-4 py-3 transition ${sponsorEnabled ? 'border-primary/60 bg-primary/10 text-primaryText' : 'border-line bg-panel2/50 text-muted'}`}>
          {t('sponsorUserOptIn')}
          <input type="checkbox" checked={sponsorEnabled} onChange={e => setSponsorEnabled(e.target.checked)} /></label>
        <p className="text-[11px] text-muted mt-1">{t('sponsorUserOptInHint')}</p>
      </div>
      {error && <p className="text-sm text-red-200 bg-red-500/10 border border-red-500/40 rounded-xl px-3 py-2" dir="auto">{error}</p>}
      <div className="flex gap-2 justify-end border-t border-lineSoft pt-4 sticky bottom-0 bg-panel pb-1">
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
    {error && <p className="text-sm text-red-200 bg-red-500/10 border border-red-500/40 rounded-xl px-3 py-2 mt-3" dir="auto">{error}</p>}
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
    <div className="relative overflow-hidden flex flex-wrap gap-2 items-center rounded-3xl border border-line bg-gradient-to-bl from-panel2 via-panel to-ink shadow-card p-3 sm:p-4">
      <span aria-hidden className="absolute inset-0 storm-lines pointer-events-none" />
<span aria-hidden className="absolute -top-8 start-16 w-32 h-32 rounded-full bg-primary/10 blur-3xl pointer-events-none" />
      <span aria-hidden className="absolute top-0 end-0 text-primary/10 pointer-events-none"><Bolt className="w-16 h-16 -rotate-12 translate-x-4 -translate-y-3" /></span>
      <div className="relative flex-1 min-w-[180px]">
        <span aria-hidden className="absolute start-3 top-1/2 -translate-y-1/2 text-faint pointer-events-none">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" className="w-4 h-4"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" strokeLinecap="round" /></svg></span>
        <input className={`${input} !ps-9 !bg-ink/70`} placeholder={t('search')} value={search}
        onChange={e => { setSearch(e.target.value); setPage(1); }} /></div>
      <select className={`${input} relative !w-auto !bg-ink/70`} value={status} onChange={e => { setStatus(e.target.value); setPage(1); }}>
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
          const a = document.createElement('a'); a.href = url; a.download = 'azarakhsh-users.csv'; a.click();
          URL.revokeObjectURL(url);
        } catch (e) { setActionError(errMsg(e)); }
      }}>{t('exportCsv')}</button>
      {isFull && <button className={btnGhost} onClick={() => run(() => api.post('/users/maintenance'))}>{t('maintenance')}</button>}
      {!readOnly && <button className={`${btnPrimary} relative`} onClick={() => setForm({})}><Bolt className="w-3.5 h-3.5" />{t('createUser')}</button>}
    </div>

    {!readOnly && selected.size > 0 && <Card className="flex flex-wrap items-center gap-2 !py-3 !border-primary/50 !bg-primary/5 shadow-glow">
      <span className="flex items-center gap-2 text-sm font-extrabold text-primaryText"><Bolt className="w-4 h-4" />{selected.size.toLocaleString(locale)} {t('selected')}</span>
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
          <table className="w-full text-sm min-w-[700px]">
            <thead><tr className="text-faint text-[11.5px] font-extrabold bg-panel2/70 border-b border-line text-start">
              {!readOnly && <th className="p-3"><input type="checkbox" checked={users.every((u: any) => selected.has(u.id))}
                onChange={e => setSelected(e.target.checked ? new Set(users.map((u: any) => u.id)) : new Set())} /></th>}
              {[t('name'), t('status'), t('usage'), t('expiry'), t('created'), t('actions')].map(h =>
                <th key={h} className="p-3 font-medium text-start">{h}</th>)}
            </tr></thead>
            <tbody>{users.map((u: any) => {
              const used = num(usedBytes(u)), lim = num(limitBytes(u));
              const st = userStatus(u);
              return <tr key={u.id} className={`border-b border-lineSoft transition ${selected.has(u.id) ? 'bg-primary/[.07]' : 'hover:bg-panel2/60'}`}>
                {!readOnly && <td className="p-3"><input type="checkbox" checked={selected.has(u.id)} onChange={() => toggle(u.id)} /></td>}
                <td className="p-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span aria-hidden className={`bolt-cut grid place-items-center w-9 h-9 shrink-0 text-sm font-black ${u.online ? 'bg-bolt text-ink shadow-glow' : 'bg-panel2 border border-line text-accentText'}`}>
                      {String(u.name ?? u.username ?? u.id).slice(0, 1).toUpperCase()}</span>
                    <div className="min-w-0">
                      <button className="font-extrabold text-text hover:text-primaryText transition truncate block max-w-[180px]" dir="ltr" onClick={() => openUser(u.id)}>{u.name ?? u.username ?? u.id}</button>
                      {Array.isArray(u.protocols) && u.protocols.length > 0 &&
                        <div className="flex flex-wrap gap-1 mt-1" dir="ltr">
                          {u.protocols.slice(0, 4).map((p: any, i: number) =>
                            <span key={i} className="text-[10px] font-bold text-accentText bg-accent/10 border border-accent/30 rounded-md px-1.5 py-px">
                              {protoName(String(typeof p === 'string' ? p : p.id ?? p.protocol))}</span>)}
                          {u.protocols.length > 4 &&
                            <span className="text-[10px] font-bold text-faint px-1 py-px">+{u.protocols.length - 4}</span>}
                        </div>}
                    </div>
                  </div>
                </td>
                <td className="p-3"><div className="flex flex-wrap gap-1"><Badge value={st} /><Badge value={u.online ? 'online' : 'offline'} />
                  {u.disconnect_failed > 0 && <Badge value="failed" />}
                  {u.disconnect_pending > 0 && <Badge value="pending" />}</div></td>
                <td className="p-3 min-w-[170px]">
                  <div className="text-xs mb-1.5 tabular-nums" dir="ltr"><span className="font-extrabold text-text">{fmtBytes(used, locale)}</span><span className="text-faint"> / {lim ? fmtBytes(lim, locale) : t('unlimited')}</span></div>
                  {lim ? <Progress percent={used !== null ? (used / lim) * 100 : null} /> : null}
                  {(u.speed_limit_up_kbps || u.speed_limit_down_kbps) ? (
                    <div className={`text-[11px] mt-1 ${u.speed_enforcement === 'active' ? 'text-muted' : 'text-warning'}`} dir="ltr">
                      ↑{u.speed_limit_up_mbps || '∞'} ↓{u.speed_limit_down_mbps || '∞'} Mbps
                      {u.speed_enforcement !== 'active' ? ` · ${u.speed_enforcement === 'not_enforced' ? t('speedNotEnforced') : t('speedUnknown')}` : ''}
                    </div>) : null}
                </td>
                <td className={`p-3 text-xs whitespace-nowrap ${st === 'expired' ? 'text-warning font-bold' : ''}`}>{pick(u, 'expires_at', 'expiry') ? fmtDate(pick(u, 'expires_at', 'expiry'), locale) : <span className="text-accentText font-bold">{t('never')}</span>}</td>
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
        <div className="flex flex-wrap gap-2 items-center justify-between p-3 text-sm bg-panel2/40 border-t border-lineSoft">
          <span className="text-muted tabular-nums">{t('page')} {page.toLocaleString(locale)} {t('of')} {pages.toLocaleString(locale)} · {total.toLocaleString(locale)} {t('users')}</span>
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
