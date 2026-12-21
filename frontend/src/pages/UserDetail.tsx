import { useState } from 'react';
import { api, absUrl, unwrap, listOf, pick, num, fmtBytes, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { protoName } from '../lib/protocols';
import { Badge, btnGhost, Card, CopyBtn, Empty, ErrorBox, Modal, Progress, Qr, Spinner, useFetch } from '../lib/ui';
import { userStatus, usedBytes, limitBytes } from './Users';
import { ConnectionTable } from './Connections';

export default function UserDetail({ id, back, role = 'owner' }: { id: string | number; back: () => void; role?: string }) {
  const readOnly = role === 'viewer';
  const { t, locale } = useI18n();
  const [qr, setQr] = useState<string | null>(null);
  const [revealedLink, setRevealedLink] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);
  const { data, error, loading, reload } = useFetch(async () => unwrap(await api.get(`/users/${id}`)), [id]);
  const conns = useFetch(async () => {
    if (readOnly) return [];
    try { return listOf(unwrap(await api.get(`/users/${id}/connections?limit=50`))); }
    catch { return []; }
  }, [id, readOnly]);
  const [notice, setNotice] = useState('');
  const disconnect = async (connId: number) => {
    try {
      const r: any = await api.post(`/connections/${connId}/disconnect`);
      setNotice(String(pick(r?.data ?? r, 'message') ?? t('disconnectRequested')));
    } catch (e: any) { setNotice(e?.message || String(e)); }
    conns.reload(); reload();
  };
  if (loading) return <Spinner />;
  if (error) return <div className="space-y-3"><button className={btnGhost} onClick={back}>← {t('back')}</button><ErrorBox error={error} onRetry={reload} /></div>;
  const d = data ?? {};
  const u = d.user ?? d;
  const sub = d.subscription ?? u.subscription ?? {};
  const rawSubLink = revealedLink ?? pick(sub, 'url', 'link', 'subscription_url') ?? pick(u, 'subscription_url', 'sub_url', 'subscription_link');
  const subLink = rawSubLink ? absUrl(String(rawSubLink)) : undefined;
  const rotateLink = async () => {
    setRotating(true);
    try {
      const r: any = await api.post(`/users/${id}/subscription/rotate`);
      const url = pick(r?.data ?? r, 'url', 'link', 'subscription_url');
      if (url) setRevealedLink(absUrl(String(url)));
      reload();
    } catch { /* surfaced by reload error state */ } finally { setRotating(false); }
  };
  const configsRaw = d.configs ?? u.configs ?? d.user_protocols ?? u.user_protocols ?? [];
  const configs: any[] = Array.isArray(configsRaw) ? configsRaw
    : Object.entries(configsRaw).map(([protocol, v]: any) => ({ protocol, ...(typeof v === 'string' ? { config: v } : v) }));
  const activity = listOf(d.events ?? d.activity ?? u.events ?? []);
  const used = num(usedBytes(u)), lim = num(limitBytes(u));
  const rows: [string, React.ReactNode][] = [
    [t('status'), <Badge value={userStatus(u)} />],
    [t('usage'), <span dir="ltr">{fmtBytes(used, locale)} / {lim ? fmtBytes(lim, locale) : t('unlimited')}</span>],
    [t('remaining'), lim !== null && used !== null ? <span dir="ltr">{fmtBytes(Math.max(0, lim - used), locale)}</span> : t('unlimited')],
    [t('startAt'), pick(u, 'start_at') ? fmtDate(u.start_at, locale) : '—'],
    [t('expiry'), pick(u, 'expires_at', 'expiry') ? fmtDate(pick(u, 'expires_at', 'expiry'), locale) : t('never')],
    [t('deviceLimit'), num(u.device_limit) ? String(u.device_limit) : t('unlimited')],
    [t('speedLimit'), (u.speed_limit_up_kbps || u.speed_limit_down_kbps)
      ? <span dir="ltr">↑{u.speed_limit_up_mbps || '∞'} ↓{u.speed_limit_down_mbps || '∞'} Mbps · {u.speed_enforcement === 'active' ? t('speedEnforced') : u.speed_enforcement === 'not_enforced' ? t('speedNotEnforced') : t('speedUnknown')}</span>
      : t('unlimited')],
    ...(u.expiry_message ? [[t('expiryMessage'), u.expiry_message] as [string, React.ReactNode]] : []),
    [t('online'), <Badge value={u.online ? 'online' : 'offline'} />],
    [t('lastSeen'), pick(u, 'last_seen_at') ? fmtDate(u.last_seen_at, locale) : '—'],
    ...(readOnly ? [] : [[t('lastIp'), u.last_ip ? <span dir="ltr">{u.last_ip}</span> : '—'] as [string, React.ReactNode]]),
    [t('lastProtocol'), u.last_protocol ? <span dir="ltr">{u.last_protocol}</span> : '—'],
    [t('activeConnections'), String(u.active_connections ?? 0)],
    [t('devices'), String(u.distinct_devices ?? 0)],
    [t('created'), fmtDate(pick(u, 'created_at'), locale)],
    ...(u.note ? [[t('note'), u.note] as [string, React.ReactNode]] : []),
  ];
  return <div className="space-y-4">
    <div className="flex items-center gap-3">
      <button className={btnGhost} onClick={back}>← {t('back')}</button>
      <h2 className="text-xl font-extrabold" dir="ltr">{u.name ?? u.username ?? u.id}</h2>
      <Badge value={userStatus(u)} />
    </div>
    <div className="grid lg:grid-cols-2 gap-4">
      <Card>
        <h3 className="font-bold mb-3">{t('subscriptionInfo')}</h3>
        <dl className="space-y-2.5 text-sm">{rows.map(([k, v]) =>
          <div key={k} className="flex items-center justify-between gap-3"><dt className="text-muted">{k}</dt><dd className="font-medium">{v}</dd></div>)}</dl>
        {lim ? <div className="mt-4"><Progress percent={used !== null ? (used / lim) * 100 : null} /></div> : null}
        {readOnly ? null : subLink
          ? <div className="mt-4 bg-ink border border-line rounded-md p-3">
              <p className="text-xs text-muted mb-1">{t('link')}</p>
              <p className="text-xs break-all" dir="ltr">{subLink}</p>
              <div className="flex gap-2 mt-3"><CopyBtn text={String(subLink)} small />
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(String(subLink))}>{t('qr')}</button>
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={rotateLink} disabled={rotating}>{t('rotate')}</button></div>
            </div>
          : <div className="mt-4">
              <p className="text-muted text-sm mb-3">{t('subLinkHint')}</p>
              <button className={btnGhost} onClick={rotateLink} disabled={rotating}>
                {rotating ? '…' : t('revealLink')}</button>
            </div>}
      </Card>
      <Card>
        <h3 className="font-bold mb-3">{t('userEvents')}</h3>
        {activity.length === 0 ? <Empty /> : <ul className="divide-y divide-line text-sm">{activity.slice(0, 15).map((e: any, i: number) =>
          <li key={i} className="py-2 flex flex-wrap gap-x-3">
            <span className="font-medium">{pick(e, 'type', 'action', 'event') ?? '—'}</span>
            <span className="text-muted">{pick(e, 'message', 'detail', 'details') ?? ''}</span>
            {pick(e, 'actor') ? <span className="text-muted text-xs" dir="ltr">{String(pick(e, 'actor'))}</span> : null}
            <span className="text-muted ms-auto text-xs">{fmtDate(pick(e, 'created_at', 'time', 'at'), locale)}</span>
          </li>)}</ul>}
      </Card>
    </div>
    {!readOnly && <Card>
      <div className="flex items-center justify-between mb-3">
        <h3 className="font-bold">{t('connectionHistory')}</h3>
        <button className={btnGhost} onClick={() => { conns.reload(); reload(); }}>↻ {t('refresh')}</button>
      </div>
      <p className="text-xs text-muted mb-3">{t('disconnectHint')}</p>
      {notice && <p className="text-sm text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-md px-3 py-2 mb-3">{notice}</p>}
      {conns.loading ? <Spinner /> : <ConnectionTable rows={conns.data ?? []} onDisconnect={disconnect} />}
    </Card>}
    {!readOnly && <Card>
      <h3 className="font-bold mb-3">{t('configs')}</h3>
      {configs.length === 0 ? <Empty /> : <div className="grid md:grid-cols-2 gap-3">{configs.map((c: any, i: number) => {
        const text = String(pick(c, 'config', 'link', 'url', 'uri', 'value') ?? '');
        const proto = String(pick(c, 'protocol', 'name', 'id') ?? '');
        return <div key={i} className="bg-panel2 border border-line rounded-lg p-4">
          <div className="flex items-center justify-between mb-2">
            <span className="font-bold" dir="ltr">{protoName(proto)}</span>
            {pick(c, 'status', 'enabled') !== undefined &&
              <Badge value={String(pick(c, 'status') ?? (c.enabled ? 'enabled' : 'disabled'))} />}
          </div>
          {text
            ? <><p className="text-xs break-all bg-ink border border-line rounded-md p-2.5 max-h-28 overflow-y-auto" dir="ltr">{text}</p>
                <div className="flex gap-2 mt-3"><CopyBtn text={text} small />
                  <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(text)}>{t('qr')}</button></div></>
            : <p className="text-muted text-sm">{t('empty')}</p>}
        </div>;
      })}</div>}
    </Card>}
    {qr && <Modal title={t('qr')} onClose={() => setQr(null)}>
      <Qr value={qr} />
      <p className="text-xs break-all text-muted mt-4" dir="ltr">{qr}</p>
      <div className="flex justify-center mt-3"><CopyBtn text={qr} /></div>
    </Modal>}
  </div>;
}
