import { useState } from 'react';
import { api, unwrap, listOf, pick, fmtBytes, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, Card, Confirm, CopyBtn, Empty, ErrorBox, FreshnessBanner, input, Spinner, useFetch } from '../lib/ui';

export function ConnectionTable({ rows, onDisconnect }: {
  rows: any[]; onDisconnect?: (id: number) => void;
}) {
  const { t, locale } = useI18n();
  if (!rows.length) return <Empty />;
  return <div className="overflow-x-auto -mx-1 px-1">
    <table className="w-full text-sm min-w-[820px]">
      <thead><tr className="text-muted text-xs border-b border-line">
        {[t('user'), 'IP', t('protocol'), t('appName'), t('device'), t('startedAt'),
          t('lastSeen'), t('traffic'), t('status'), t('actions')].map(h =>
          <th key={h} className="text-start font-medium p-3 whitespace-nowrap">{h}</th>)}
      </tr></thead>
      <tbody className="divide-y divide-line">{rows.map((r: any) =>
        <tr key={r.id} className="hover:bg-panel2/60">
          <td className="p-3 font-medium" dir="ltr">{r.username ?? '—'}</td>
          <td className="p-3 tabular-nums" dir="ltr">{r.ip || '—'}</td>
          <td className="p-3" dir="ltr">{r.protocol || '—'}</td>
          <td className="p-3" dir="auto">{r.app || '—'}</td>
          <td className="p-3" dir="auto">{r.device || '—'}</td>
          <td className="p-3 whitespace-nowrap text-muted">{fmtDate(r.started_at, locale)}</td>
          <td className="p-3 whitespace-nowrap text-muted">{fmtDate(r.last_seen_at, locale)}</td>
          <td className="p-3 tabular-nums whitespace-nowrap" dir="ltr">
            ↓ {fmtBytes(r.download_bytes, locale)} · ↑ {fmtBytes(r.upload_bytes, locale)}</td>
          <td className="p-3"><div className="flex flex-col items-start gap-1">
            <Badge value={r.online ? 'online' : r.ended_at ? 'ended' : 'offline'} />
            {r.disconnect_status && r.disconnect_status !== 'none' &&
              <Badge value={r.disconnect_status} />}
            {r.tombstone && <span className="text-[11px] text-amber-300">{t('tombstone')}</span>}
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
    <Card>
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <h3 className="font-bold">{t('connections')}</h3>
        <span className="text-xs text-muted" dir="ltr">{data?.total ?? rows.length}</span>
        <div className="ms-auto flex flex-wrap items-center gap-2">
          <input className={`${input} !w-44 !py-1.5`} placeholder={t('search')}
            value={search} onChange={e => setSearch(e.target.value)} />
          <select className={`${input} !w-auto !py-1.5`} value={filter}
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
      <p className="text-xs text-muted mb-3">{t('disconnectHint')}</p>
      {notice && <p className="text-sm text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-md px-3 py-2 mb-3">{notice}</p>}
      {loading ? <Spinner /> : error ? <ErrorBox error={error} onRetry={reload} />
        : <ConnectionTable rows={rows} onDisconnect={disconnect} />}
    </Card>
    {(role === 'owner' || role === 'admin') && <Card>
      <h3 className="font-bold mb-2">{t('telemetryToken')}</h3>
      <p className="text-sm text-muted mb-3">{t('telemetryHint')}</p>
      {token
        ? <div className="bg-ink border border-line rounded-md p-3">
            <p className="text-xs break-all" dir="ltr">{token}</p>
            <div className="mt-3"><CopyBtn text={token} small /></div>
          </div>
        : <button className={btnGhost} onClick={() => setConfirmRotate(true)}>{t('rotateTelemetryToken')}</button>}
    </Card>}
    {confirmRotate && <Confirm message={t('telemetryHint')}
      onClose={() => setConfirmRotate(false)} onOk={rotate} />}
  </div>;
}
