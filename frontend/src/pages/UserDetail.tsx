import { useState } from 'react';
import { api, absUrl, unwrap, listOf, pick, num, fmtBytes, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { protoName } from '../lib/protocols';
import { Badge, btnGhost, Card, CopyBtn, Empty, ErrorBox, Modal, Progress, Qr, Spinner, useFetch } from '../lib/ui';
import { userStatus, usedBytes, limitBytes } from './Users';

export default function UserDetail({ id, back }: { id: string | number; back: () => void }) {
  const { t, locale } = useI18n();
  const [qr, setQr] = useState<string | null>(null);
  const [revealedLink, setRevealedLink] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);
  const { data, error, loading, reload } = useFetch(async () => unwrap(await api.get(`/users/${id}`)), [id]);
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
  const activity = listOf(d.activity ?? d.events ?? u.activity ?? []);
  const used = num(usedBytes(u)), lim = num(limitBytes(u));
  const rows: [string, React.ReactNode][] = [
    [t('status'), <Badge value={userStatus(u)} />],
    [t('usage'), <span dir="ltr">{fmtBytes(used, locale)} / {lim ? fmtBytes(lim, locale) : t('unlimited')}</span>],
    [t('remaining'), lim !== null && used !== null ? <span dir="ltr">{fmtBytes(Math.max(0, lim - used), locale)}</span> : t('unlimited')],
    [t('expiry'), pick(u, 'expires_at', 'expiry') ? fmtDate(pick(u, 'expires_at', 'expiry'), locale) : t('never')],
    [t('created'), fmtDate(pick(u, 'created_at'), locale)],
    ...(u.note ? [[t('note'), u.note] as [string, React.ReactNode]] : []),
  ];
  return <div className="space-y-4">
    <div className="flex items-center gap-3">
      <button className={btnGhost} onClick={back}>← {t('back')}</button>
      <h2 className="text-xl font-black" dir="ltr">{u.name ?? u.username ?? u.id}</h2>
      <Badge value={userStatus(u)} />
    </div>
    <div className="grid lg:grid-cols-2 gap-4">
      <Card>
        <h3 className="font-bold mb-3">{t('subscriptionInfo')}</h3>
        <dl className="space-y-2.5 text-sm">{rows.map(([k, v]) =>
          <div key={k} className="flex items-center justify-between gap-3"><dt className="text-muted">{k}</dt><dd className="font-medium">{v}</dd></div>)}</dl>
        {lim ? <div className="mt-4"><Progress percent={used !== null ? (used / lim) * 100 : null} /></div> : null}
        {subLink
          ? <div className="mt-4 bg-ink border border-line rounded-xl p-3">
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
        <h3 className="font-bold mb-3">{t('activity')}</h3>
        {activity.length === 0 ? <Empty /> : <ul className="divide-y divide-line text-sm">{activity.slice(0, 15).map((e: any, i: number) =>
          <li key={i} className="py-2 flex flex-wrap gap-x-3">
            <span className="font-medium">{pick(e, 'type', 'action', 'event') ?? '—'}</span>
            <span className="text-muted">{pick(e, 'message', 'detail', 'details') ?? ''}</span>
            <span className="text-muted ms-auto text-xs">{fmtDate(pick(e, 'created_at', 'time', 'at'), locale)}</span>
          </li>)}</ul>}
      </Card>
    </div>
    <Card>
      <h3 className="font-bold mb-3">{t('configs')}</h3>
      {configs.length === 0 ? <Empty /> : <div className="grid md:grid-cols-2 gap-3">{configs.map((c: any, i: number) => {
        const text = String(pick(c, 'config', 'link', 'url', 'uri', 'value') ?? '');
        const proto = String(pick(c, 'protocol', 'name', 'id') ?? '');
        return <div key={i} className="bg-panel2 border border-line rounded-2xl p-4">
          <div className="flex items-center justify-between mb-2">
            <span className="font-bold" dir="ltr">{protoName(proto)}</span>
            {pick(c, 'status', 'enabled') !== undefined &&
              <Badge value={String(pick(c, 'status') ?? (c.enabled ? 'enabled' : 'disabled'))} />}
          </div>
          {text
            ? <><p className="text-xs break-all bg-ink border border-line rounded-xl p-2.5 max-h-28 overflow-y-auto" dir="ltr">{text}</p>
                <div className="flex gap-2 mt-3"><CopyBtn text={text} small />
                  <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} onClick={() => setQr(text)}>{t('qr')}</button></div></>
            : <p className="text-muted text-sm">{t('empty')}</p>}
        </div>;
      })}</div>}
    </Card>
    {qr && <Modal title={t('qr')} onClose={() => setQr(null)}>
      <Qr value={qr} />
      <p className="text-xs break-all text-muted mt-4" dir="ltr">{qr}</p>
      <div className="flex justify-center mt-3"><CopyBtn text={qr} /></div>
    </Modal>}
  </div>;
}
