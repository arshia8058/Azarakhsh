import { useState } from 'react';
import { api, absUrl, unwrap, listOf, pick, num, fmtBytes, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { protoName } from '../lib/protocols';
import { Badge, btnGhost, Card, CopyBtn, Empty, ErrorBox, Modal, Progress, Qr, Spinner, useFetch } from '../lib/ui';
import { userStatus, usedBytes, limitBytes } from './Users';
import { ConnectionTable } from './Connections';

function Bolt({ className = 'w-4 h-4' }: { className?: string }) {
  return <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden className={className}>
    <path d="M13.2 2 4.6 13.4h5L8.4 22l8.9-11.7h-5.1L13.2 2Z" /></svg>;
}
function Head({ title, tone = 'text-primary' }: { title: string; tone?: string }) {
  return <div className="flex items-center gap-2.5 mb-4">
    <span className={`${tone} shrink-0`}><Bolt className="w-4 h-4" /></span>
    <h3 className="font-extrabold text-[15px] tracking-tight">{title}</h3>
    <span aria-hidden className="h-px flex-1 bg-gradient-to-l from-transparent via-line to-accent/50" />
  </div>;
}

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
    <div className="relative overflow-hidden rounded-3xl border border-line bg-gradient-to-bl from-panel2 via-panel to-ink shadow-card p-4 sm:p-5 animate-fadeUp">
      <span aria-hidden className="absolute inset-0 storm-lines pointer-events-none" />
<span aria-hidden className="absolute -top-10 start-24 w-40 h-40 rounded-full bg-primary/10 blur-3xl pointer-events-none" />
      <span aria-hidden className="absolute top-0 end-0 text-primary/10 pointer-events-none"><Bolt className="w-24 h-24 -rotate-12 translate-x-5 -translate-y-4" /></span>
      <div className="relative flex flex-wrap items-center gap-3 sm:gap-4">
        <button className={btnGhost} onClick={back}>← {t('back')}</button>
        <span aria-hidden className={`bolt-cut grid place-items-center w-14 h-14 shrink-0 text-2xl font-black ${u.online ? 'bg-bolt text-ink shadow-glow' : 'bg-panel2 border border-line text-accentText'}`}>
          {String(u.name ?? u.username ?? u.id).slice(0, 1).toUpperCase()}</span>
        <div className="min-w-0">
          <h2 className="text-2xl font-black tracking-tight truncate" dir="ltr">{u.name ?? u.username ?? u.id}</h2>
          <div className="flex flex-wrap gap-1.5 mt-1.5">
            <Badge value={userStatus(u)} /><Badge value={u.online ? 'online' : 'offline'} />
          </div>
        </div>
        <div className="ms-auto text-end min-w-[150px]">
          <p className="text-[11px] font-bold text-faint">{t('usage')}</p>
          <p className="text-lg font-extrabold tabular-nums" dir="ltr">
            <span className="text-primaryText">{fmtBytes(used, locale)}</span>
            <span className="text-faint text-sm"> / {lim ? fmtBytes(lim, locale) : t('unlimited')}</span></p>
          {lim ? <div className="mt-1.5"><Progress percent={used !== null ? (used / lim) * 100 : null} /></div> : null}
        </div>
      </div>
    </div>
    <div className="grid lg:grid-cols-2 gap-4">
      <Card>
        <Head title={t('subscriptionInfo')} />
        <dl className="grid sm:grid-cols-2 gap-x-7 text-sm">{rows.map(([k, v]) =>
          <div key={k} className="flex items-center justify-between gap-3 py-2 border-b border-lineSoft min-w-0">
            <dt className="text-faint text-xs font-bold shrink-0">{k}</dt>
            <dd className="font-semibold text-end break-words min-w-0">{v}</dd></div>)}</dl>
        {lim ? <div className="mt-4"><Progress percent={used !== null ? (used / lim) * 100 : null} /></div> : null}
        {readOnly ? null : subLink
          ? <div className="mt-4 relative overflow-hidden bg-ink border border-primary/40 rounded-2xl p-3.5">
              <span aria-hidden className="absolute top-0 start-0 h-full w-[3px] bg-primary shadow-glow" />
              <p className="text-[11px] font-extrabold text-primaryText mb-1.5 flex items-center gap-1.5"><Bolt className="w-3 h-3" />{t('link')}</p>
              <p className="text-xs break-all leading-relaxed text-muted" dir="ltr">{subLink}</p>
              <div className="flex gap-2 mt-3"><CopyBtn text={String(subLink)} small />
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(String(subLink))}>{t('qr')}</button>
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={rotateLink} disabled={rotating}>{t('rotate')}</button></div>
            </div>
          : <div className="mt-4 rounded-2xl border border-dashed border-line bg-ink/40 p-4">
              <p className="text-muted text-sm mb-3 leading-relaxed">{t('subLinkHint')}</p>
              <button className={btnGhost} onClick={rotateLink} disabled={rotating}>
                {rotating ? '…' : t('revealLink')}</button>
            </div>}
      </Card>
      <Card>
        <Head title={t('userEvents')} tone="text-accentText" />
        {activity.length === 0 ? <Empty /> : <ol className="relative ms-2 border-s border-lineSoft text-sm">{activity.slice(0, 15).map((e: any, i: number) =>
          <li key={i} className="relative ps-6 py-2 flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
            <span aria-hidden className={`absolute -start-[5px] top-3.5 w-[9px] h-[9px] rotate-45 border border-ink ${i === 0 ? 'bg-primary shadow-glow' : 'bg-line'}`} />
            <span className="font-bold" dir="auto">{pick(e, 'type', 'action', 'event') ?? '—'}</span>
            <span className="text-muted" dir="auto">{pick(e, 'message', 'detail', 'details') ?? ''}</span>
            {pick(e, 'actor') ? <span className="text-accentText text-xs font-semibold" dir="ltr">{String(pick(e, 'actor'))}</span> : null}
            <span className="text-faint ms-auto text-xs tabular-nums whitespace-nowrap">{fmtDate(pick(e, 'created_at', 'time', 'at'), locale)}</span>
          </li>)}</ol>}
      </Card>
    </div>
    {!readOnly && <Card>
      <div className="flex items-center gap-2.5 mb-2">
        <span className="text-accentText shrink-0"><Bolt className="w-4 h-4" /></span>
        <h3 className="font-extrabold text-[15px] tracking-tight">{t('connectionHistory')}</h3>
        <span aria-hidden className="h-px flex-1 bg-gradient-to-l from-transparent via-line to-accent/50" />
        <button className={btnGhost} onClick={() => { conns.reload(); reload(); }}>↻ {t('refresh')}</button>
      </div>
      <p className="text-xs text-muted mb-3">{t('disconnectHint')}</p>
      {notice && <p className="text-sm text-warning bg-warning/10 border border-warning/30 rounded-xl px-3 py-2 mb-3">{notice}</p>}
      {conns.loading ? <Spinner /> : <ConnectionTable rows={conns.data ?? []} onDisconnect={disconnect} />}
    </Card>}
    {!readOnly && <Card>
      <Head title={t('configs')} />
      {configs.length === 0 ? <Empty /> : <div className="grid md:grid-cols-2 gap-3">{configs.map((c: any, i: number) => {
        const text = String(pick(c, 'config', 'link', 'url', 'uri', 'value') ?? '');
        const proto = String(pick(c, 'protocol', 'name', 'id') ?? '');
        return <div key={i} className="relative overflow-hidden bg-gradient-to-bl from-panel2 to-ink border border-lineSoft hover:border-line rounded-2xl p-4 transition">
          <span aria-hidden className={`absolute top-0 start-0 h-[3px] w-16 ${i % 2 ? 'bg-accent' : 'bg-primary shadow-glow'}`} />
          <div className="flex items-center justify-between gap-2 mb-2.5">
            <span className="flex items-center gap-2 font-extrabold" dir="ltr">
              <span className={i % 2 ? 'text-accentText' : 'text-primary'}><Bolt className="w-3.5 h-3.5" /></span>{protoName(proto)}</span>
            {pick(c, 'status', 'enabled') !== undefined &&
              <Badge value={String(pick(c, 'status') ?? (c.enabled ? 'enabled' : 'disabled'))} />}
          </div>
          {text
            ? <><p className="text-xs break-all leading-relaxed text-muted bg-ink/80 border border-lineSoft rounded-xl p-2.5 max-h-28 overflow-y-auto" dir="ltr">{text}</p>
                {proto === 'amneziawg' && <p className="text-xs text-muted leading-relaxed mt-2.5">{t('awgConfHint')}</p>}
                <div className="flex flex-wrap gap-2 mt-3"><CopyBtn text={text} small />
                  <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(text)}>{t('qr')}</button>
                  {proto === 'amneziawg' && subLink &&
                    <a className={`${btnGhost} !px-2.5 !py-1.5 text-xs inline-flex items-center`} href={`${subLink}/amneziawg.conf`} download>{t('awgConfDownload')}</a>}</div></>
            : <p className="text-muted text-sm">{t('empty')}</p>}
        </div>;
      })}</div>}
    </Card>}
    {qr && <Modal title={t('qr')} onClose={() => setQr(null)}>
      <div className="rounded-3xl border border-primary/30 bg-ink/50 py-5 px-3">
        <Qr value={qr} />
        <p className="text-xs break-all text-muted mt-4 leading-relaxed" dir="ltr">{qr}</p>
      </div>
      <div className="flex justify-center mt-3"><CopyBtn text={qr} /></div>
    </Modal>}
  </div>;
}
