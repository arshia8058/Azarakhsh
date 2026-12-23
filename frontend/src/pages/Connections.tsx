import { useState } from 'react';
import { api, unwrap, listOf, pick, fmtBytes, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, Card, Confirm, CopyBtn, Empty, ErrorBox, FreshnessBanner, input, Spinner, useFetch } from '../lib/ui';

function Bolt({ className = 'w-4 h-4' }: { className?: string }) {
  return <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden className={className}>
    <path d="M13.2 2 4.6 13.4h5L8.4 22l8.9-11.7h-5.1L13.2 2Z" /></svg>;
}

export function ConnectionTable({ rows, onDisconnect }: {
  rows: any[]; onDisconnect?: (id: number) => void;
}) {
  const { t, locale } = useI18n();
  if (!rows.length) return <Empty />;
  return <div className="overflow-x-auto -mx-1 px-1">
    <table className="w-full text-sm min-w-[820px]">
      <thead><tr className="text-faint text-[11.5px] font-extrabold bg-panel2/70 border-b border-line">
        {[t('user'), 'IP', t('protocol'), t('appName'), t('device'), t('startedAt'),
          t('lastSeen'), t('traffic'), t('status'), t('actions')].map(h =>
          <th key={h} className="text-start p-3 whitespace-nowrap">{h}</th>)}
      </tr></thead>
      <tbody className="divide-y divide-lineSoft">{rows.map((r: any) =>
        <tr key={r.id} className={`transition ${r.online ? 'hover:bg-panel2/60' : 'opacity-60 hover:opacity-100 hover:bg-panel2/40'}`}>
          <td className="p-3">
            <span className="flex items-center gap-2.5">
              <span aria-hidden className={`bolt-cut grid place-items-center w-8 h-8 shrink-0 text-xs font-black ${r.online ? 'bg-bolt text-ink shadow-glow' : 'bg-panel2 border border-line text-faint'}`}>
                {String(r.username ?? '—').slice(0, 1).toUpperCase()}</span>
              <span className="font-extrabold" dir="ltr">{r.username ?? '—'}</span>
            </span></td>
          <td className="p-3 tabular-nums text-muted" dir="ltr">{r.ip || '—'}</td>
          <td className="p-3" dir="ltr">{r.protocol
            ? <span className="text-[11px] font-bold text-accentText bg-accent/10 border border-accent/30 rounded-md px-1.5 py-0.5 whitespace-nowrap">{r.protocol}</span>
            : '—'}</td>
          <td className="p-3" dir="auto">{r.app || '—'}</td>
          <td className="p-3" dir="auto">{r.device || '—'}</td>
          <td className="p-3 whitespace-nowrap text-muted">{fmtDate(r.started_at, locale)}</td>
          <td className="p-3 whitespace-nowrap text-muted">{fmtDate(r.last_seen_at, locale)}</td>
          <td className="p-3 tabular-nums whitespace-nowrap text-xs" dir="ltr">
            <span className="font-extrabold text-primaryText">↓ {fmtBytes(r.download_bytes, locale)}</span>
            <span className="text-faint"> · </span>
            <span className="font-bold text-accentText">↑ {fmtBytes(r.upload_bytes, locale)}</span></td>
          <td className="p-3"><div className="flex flex-col items-start gap-1">
            <Badge value={r.online ? 'online' : r.ended_at ? 'ended' : 'offline'} />
            {r.disconnect_status && r.disconnect_status !== 'none' &&
              <Badge value={r.disconnect_status} />}
            {r.tombstone && <span className="text-[11px] text-warning">{t('tombstone')}</span>}
            {r.disconnect_reason &&
              <span className="text-[11px] text-muted" dir="ltr">
                {t('disconnectReason')}: {r.disconnect_reason}
                {r.disconnect_attempts ? ` · ×${r.disconnect_attempts}` : ''}</span>}
            {r.disconnect_last_error &&
              <span className="text-[11px] text-red-300" dir="auto">{r.disconnect_last_error}</span>}
          </div></td>
          <td className="p-3">
            {onDisconnect && !r.ended_at && r.disconnect_status !== 'pending' &&
              <button className={`${btnDanger} !px-2.5 !py-1.5 text-xs`}
                onClick={() => onDisconnect(r.id)}>{t('disconnect')}</button>}
          </td>
        </tr>)}
      </tbody>
    </table>
  </div>;
}

export default function Connections({ role = 'owner' }: { role?: string }) {
  const { t } = useI18n();
  const [filter, setFilter] = useState('active');
  const [search, setSearch] = useState('');
  const [token, setToken] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [confirmRotate, setConfirmRotate] = useState(false);
  const { data, error, loading, reload } = useFetch(async () => {
    const q = new URLSearchParams({ status: filter, limit: '200' });
    if (search.trim()) q.set('search', search.trim());
    return unwrap(await api.get(`/connections?${q}`));
  }, [filter, search], 30000);
  const rows = listOf(data ?? {});
  const disconnect = async (id: number) => {
    try {
      const r: any = await api.post(`/connections/${id}/disconnect`);
      setNotice(String(pick(r?.data ?? r, 'message') ?? t('disconnectRequested')));
    } catch (e: any) { setNotice(e?.message || String(e)); }
    reload();
  };
  const rotate = async () => {
    try {
      const r: any = await api.post('/telemetry/token/rotate');
      setToken(String(pick(r?.data ?? r, 'token') ?? ''));
    } catch (e: any) { setNotice(e?.message || String(e)); }
  };
  return <div className="space-y-4">
    <FreshnessBanner data={data ?? {}} />
    <Card className="!p-0 overflow-hidden">
      <div className="relative overflow-hidden flex flex-wrap items-center gap-3 px-4 sm:px-5 py-4 bg-gradient-to-bl from-panel2 via-panel to-ink border-b border-lineSoft">
        <span aria-hidden className="absolute inset-0 storm-lines pointer-events-none" />
<span aria-hidden className="absolute -top-8 start-20 w-32 h-32 rounded-full bg-accent/10 blur-3xl pointer-events-none" />
        <span className="bolt-cut relative grid place-items-center w-11 h-11 bg-bolt text-ink shadow-glow"><Bolt className="w-5 h-5" /></span>
        <div className="relative">
          <h3 className="font-extrabold text-[15px] leading-tight">{t('connections')}</h3>
          <p className="text-xs text-muted tabular-nums" dir="auto">{data?.total ?? rows.length}</p>
        </div>
        <div className="relative ms-auto flex flex-wrap items-center gap-2">
          <input className={`${input} !w-44 !py-1.5 !bg-ink/70`} placeholder={t('search')}
            value={search} onChange={e => setSearch(e.target.value)} />
          <select className={`${input} !w-auto !py-1.5 !bg-ink/70`} value={filter}
            onChange={e => setFilter(e.target.value)}>
            <option value="active">{t('activeOnly')}</option>
            <option value="all">{t('allConnections')}</option>
            <option value="ended">{t('endedAt')}</option>
            <option value="disconnect_pending">{t('disconnectPending')}</option>
            <option value="disconnect_failed">{t('disconnectFailed')}</option>
            <option value="disconnect_acked">{t('disconnectAcked')}</option>
            <option value="tombstone">{t('tombstone')}</option>
          </select>
          <button className={btnGhost} onClick={reload}>↻ {t('refresh')}</button>
        </div>
      </div>
      <div className="p-4 sm:p-5 pt-3">
        <p className="text-xs text-muted mb-3 leading-relaxed">{t('disconnectHint')}</p>
        {notice && <p className="flex gap-2 text-sm text-warning bg-warning/10 border border-warning/30 rounded-xl px-3 py-2.5 mb-3" dir="auto">
          <span className="shrink-0 mt-0.5"><Bolt className="w-3.5 h-3.5" /></span>{notice}</p>}
        {loading ? <Spinner /> : error ? <ErrorBox error={error} onRetry={reload} />
          : <ConnectionTable rows={rows} onDisconnect={disconnect} />}
      </div>
    </Card>
    {(role === 'owner' || role === 'admin') && <Card className="!border-warning/30">
      <div className="flex items-center gap-2.5 mb-2">
        <span className="text-warning shrink-0"><Bolt className="w-4 h-4" /></span>
        <h3 className="font-extrabold text-[15px] tracking-tight">{t('telemetryToken')}</h3>
        <span aria-hidden className="h-px flex-1 bg-gradient-to-l from-transparent via-line to-warning/40" />
      </div>
      <p className="text-sm text-muted mb-3 leading-relaxed">{t('telemetryHint')}</p>
      {token
        ? <div className="relative overflow-hidden bg-ink border border-warning/40 rounded-2xl p-3.5">
            <span aria-hidden className="absolute top-0 start-0 h-full w-[3px] bg-warning" />
            <p className="text-xs break-all leading-relaxed text-muted" dir="ltr">{token}</p>
            <div className="mt-3"><CopyBtn text={token} small /></div>
          </div>
        : <button className={btnGhost} onClick={() => setConfirmRotate(true)}>{t('rotateTelemetryToken')}</button>}
    </Card>}
    {confirmRotate && <Confirm message={t('telemetryHint')}
      onClose={() => setConfirmRotate(false)} onOk={rotate} />}
  </div>;
}
