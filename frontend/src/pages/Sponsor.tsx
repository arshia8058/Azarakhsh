import { useState } from 'react';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnDanger, btnGhost, btnPrimary, Card, Confirm, CopyBtn,
         Empty, ErrorBox, input, label, Modal, Qr, Spinner, useFetch, errMsg }
  from '../lib/ui';

/** Telegram Sponsored Channel section.
 *  Truth of the protocol: the channel is NOT encoded in the secret.
 *  Each channel owns one proxy secret; the admin registers
 *  host:port + that bare 32-hex secret in @MTProxybot, receives a
 *  32-hex adtag, sets the promoted public channel in the bot, and
 *  saves the adtag here. The telemt core (middle-proxy mode) then
 *  presents the adtag per secret group; assigned users get tg://
 *  links with their channel group's secret. */

const GUIDE_FA: [string, string][] = [
  ['۱. کانال اسپانسری چیست؟',
   'وقتی کاربر با پروکسی تلگرام شما وصل می‌شود، تلگرام کانال شما را بالای لیست چت‌هایش نشان می‌دهد با برچسب «اسپانسر پروکسی». کاربر خودش انتخاب می‌کند عضو شود؛ عضویت اجباری نیست. این قابلیت فقط برای پروکسی MTProto است، نه بقیه پروتکل‌ها.'],
  ['۲. ساخت کانال تلگرام',
   'در تلگرام یک کانال عمومی بسازید (کانال خصوصی قبول نمی‌شود). برای کانال یک یوزرنیم عمومی بگذارید، مثل @mychannel. چند پست اول را منتشر کنید تا کانال خالی نباشد.'],
  ['۳. اطلاعات لازم',
   'سه چیز لازم دارید: یوزرنیم کانال، آدرس و پورت پروکسی (بالای همین صفحه نشان داده می‌شود)، و Secret همین کانال که پنل برایتان می‌سازد.'],
  ['۴. ثبت کانال در پنل آذرخش',
   'دکمه «کانال اسپانسری جدید» را بزنید، نام و یوزرنیم کانال را وارد کنید و ذخیره کنید. پنل خودکار یک Secret جدا برای این کانال می‌سازد و روی کارت کانال نشانش می‌دهد.'],
  ['۵. گرفتن adtag از @MTProxybot',
   'در تلگرام به @MTProxybot بروید و /newproxy را بفرستید. اول آدرس و پورت پروکسی را بفرستید (مثل example.com:25235). بعد Secret کانال را بفرستید؛ فقط همان ۳۲ رقم هگز ساده، نه نسخه بلند ee. ربات یک کد ۳۲ رقمی (adtag) می‌دهد. لینکی که ربات می‌دهد را پخش نکنید؛ لینک درست را پنل می‌سازد.'],
  ['۶. وصل کردن کانال و ذخیره adtag',
   'در @MTProxybot دستور /myproxies را بزنید، پروکسی ثبت‌شده را انتخاب کنید، «Set promotion» را بزنید و لینک عمومی کانال را بفرستید (مثل https://t.me/mychannel). بعد adtag را در کارت کانال در پنل وارد و ذخیره کنید. وضعیت کانال باید «فعال» شود.'],
  ['۷. اختصاص به کاربران',
   'روی کارت کانال انتخاب کنید: «برای همه کاربران پروکسی» یا فقط کاربران انتخابی (تیک بزنید و ذخیره کنید). هر کاربر حداکثر یک کانال می‌بیند؛ برای گروه‌های متفاوت کانال جدا بسازید.'],
  ['۸. لینک اتصال و بررسی در تلگرام',
   'کاربر لینک تازه را از اشتراکش می‌گیرد (یا لینک پروکسی روی کارت کانال). لینک را در تلگرام رسمی باز کنید و وصل شوید. کانال اسپانسری بالای لیست چت‌ها دیده می‌شود. نکته: اگر خودتان عضو کانال هستید، تلگرام آن را به شما نشان نمی‌دهد؛ با یک حساب دیگر که عضو نیست تست کنید. اعمال تغییر در تلگرام ممکن است تا حدود یک ساعت طول بکشد.'],
  ['۹. عیب‌یابی',
   'کانال دیده نمی‌شود؟ این‌ها را چک کنید: کانال عمومی است؟ adtag دقیقاً همان کد ربات است (۳۲ رقم هگز)؟ در ربات Set promotion انجام شده؟ یک ساعت صبر کرده‌اید؟ حساب تست عضو کانال نیست؟ Secret عوض شده ولی دوباره در ربات ثبت نشده؟ وضعیت کانال در پنل «فعال» است و سیستم اسپانسری روشن است؟'],
];
const GUIDE_EN: [string, string][] = [
  ['1. What is a sponsored channel?',
   'When a user connects through your Telegram proxy, Telegram pins your channel at the top of their chat list labelled as the proxy sponsor. Joining is their choice, never forced. This works only for MTProto proxies, not other protocols.'],
  ['2. Create the Telegram channel',
   'Create a public channel (private channels are not accepted) with a public username such as @mychannel, and publish a few posts first.'],
  ['3. What you need',
   'The channel username, the proxy host and port (shown at the top of this page), and this channel secret that the panel generates.'],
  ['4. Register the channel in Azarakhsh',
   'Press “New sponsor channel”, enter the name and username, and save. The panel generates a dedicated secret for this channel and shows it on its card.'],
  ['5. Get the adtag from @MTProxybot',
   'Open @MTProxybot and send /newproxy. Send the proxy host and port (e.g. example.com:25235), then the channel secret — only the bare 32 hex chars, not the long ee form. The bot returns a 32-char adtag. Do not distribute the link the bot gives; the panel builds the working link.'],
  ['6. Attach the channel and save the adtag',
   'In @MTProxybot send /myproxies, pick the registered proxy, tap “Set promotion” and send the public channel link (e.g. https://t.me/mychannel). Then paste the adtag into the channel card here and save. The status should become active.'],
  ['7. Assign to users',
   'On the channel card choose “for all proxy users” or selected users only (tick and save). Each user sees at most one channel; create separate channels for separate groups.'],
  ['8. Proxy link and checking in Telegram',
   'Users get the fresh link from their subscription (or the proxy link on the channel card). Open it in the official Telegram app and connect; the sponsored channel appears atop the chat list. If you are already subscribed, Telegram will not show it to you — test with a non-subscribed account. Changes can take about an hour to propagate.'],
  ['9. Troubleshooting',
   'Channel not showing? Check: channel is public; adtag is exactly the bot code (32 hex); Set promotion was done in the bot; you waited about an hour; the test account is not subscribed; the secret was not rotated without re-registering; the channel status here is active and the sponsor system is on.'],
];

function Diagram() {
  return <svg viewBox="0 0 640 120" className="w-full max-w-[640px] mx-auto" role="img"
    aria-label="user to proxy to telegram">
    <defs>
      <marker id="sp-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7"
        markerHeight="7" orient="auto-start-reverse">
        <path d="M0 0L10 5L0 10z" fill="currentColor" /></marker>
    </defs>
    {[['کاربر تلگرام', 70], ['پروکسی آذرخش', 250], ['تلگرام', 430], ['کانال اسپانسری', 570]]
      .map(([txt, x]) => <g key={txt as string}>
        <rect x={(x as number) - 62} y="38" width="124" height="44" rx="12"
          className="fill-panel2 stroke-line" />
        <text x={x as number} y="65" textAnchor="middle" fontSize="14"
          className="fill-current font-bold">{txt}</text>
      </g>)}
    {[132, 312, 492].map(x => <line key={x} x1={x} y1="60" x2={x + 54} y2="60"
      stroke="currentColor" strokeWidth="2" markerEnd="url(#sp-arr)" />)}
    <text x="285" y="26" textAnchor="middle" fontSize="12" className="fill-current">
      adtag</text>
  </svg>;
}

export default function Sponsor() {
  const { t, lang } = useI18n();
  const [form, setForm] = useState<any>(null);
  const [assign, setAssign] = useState<any>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<null | { msg: string; fn: () => Promise<void> }>(null);
  const [actionError, setActionError] = useState('');
  const [showGuide, setShowGuide] = useState(false);
  const [genHash, setGenHash] = useState('');
  // 32-hex Telegram proxy secret from the browser CSPRNG
  // (16 random bytes). Never Math.random.
  const generateHash = () => {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    setGenHash([...bytes].map(b => b.toString(16).padStart(2, '0')).join(''));
  };
  const { data, error, loading, reload } =
    useFetch(async () => api.get('/sponsor-channels'));
  const [stats, setStats] = useState<any>(null);
  const loadStats = async () => {
    try { setStats(await api.get('/sponsor-channels/mtproto-stats')); }
    catch { setStats({ available: false }); }
  };
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const channels: any[] = data?.channels ?? [];
  const users: any[] = data?.users ?? [];
  const mt = data?.mtproto ?? {};
  const guide = lang === 'fa' ? GUIDE_FA : GUIDE_EN;
  const run = async (fn: () => Promise<any>) => {
    setActionError('');
    try { await fn(); await reload(); } catch (e) { setActionError(errMsg(e)); }
  };
  const save = () => run(async () => {
    const body: any = { name: form.name, username: form.username,
      enabled: form.enabled !== false,
      apply_to_all: !!form.apply_to_all };
    // Empty adtag on edit means "keep the saved one" (it is never
    // shown back); on create it means "not registered yet".
    if (!form.id || form.adtag) body.adtag = form.adtag;
    // Optional operator secret from the hash generator (create
    // only); empty keeps the panel auto-generating one.
    if (!form.id && form.secret) body.secret = form.secret;
    if (form.id) await api.put(`/sponsor-channels/${form.id}`, body);
    else await api.post('/sponsor-channels', body);
    setForm(null);
  });
  const statusBadge = (c: any) => c.status === 'active'
    ? <Badge value="active" />
    : <span className="text-xs font-bold text-warning">
        {c.status === 'incomplete' ? t('sponsorIncomplete') : t('disabled')}</span>;
  return <div className="space-y-4">
    <Card>
      <div className="flex flex-wrap items-center gap-3">
        <p className="font-extrabold flex-1">{t('sponsorSystem')}</p>
        <button className={data?.system_enabled ? btnGhost : btnPrimary}
          onClick={() => run(() => api.put('/sponsor-channels/system',
            { enabled: !data?.system_enabled }))}>
          {data?.system_enabled ? t('disable') : t('enable')}</button>
      </div>
      <p className="text-sm text-muted leading-relaxed mt-2">{t('sponsorTruth')}</p>
      <p className="text-sm leading-relaxed mt-2">
        {mt.mode === 'middle' ? t('sponsorModeMiddle') : t('sponsorModeDirect')}
      </p>
      <p className="text-xs text-muted mt-2" dir="ltr">
        {t('sponsorCore')} · {mt.host || '—'}:{mt.port} · SNI {mt.sni || '—'}
        {mt.split ? ` · direct SNI ${mt.direct_sni} :${mt.direct_port}` : ''}
      </p>
      {mt.split && <p className="text-sm text-warning leading-relaxed mt-2">
        {t('mtSplitHint')}</p>}
      <div className="text-primaryText mt-3"><Diagram /></div>
      <div className="flex flex-wrap gap-2 mt-3">
        <button className={btnPrimary}
          onClick={() => setForm({ name: '', username: '', adtag: '', secret: '',
            enabled: true, apply_to_all: false })}>{t('sponsorNew')}</button>
        <button className={btnGhost} onClick={() => setShowGuide(!showGuide)}>
          {t('sponsorGuide')}</button>
      </div>
    </Card>
    <Card>
      <div className="flex flex-wrap items-center gap-3">
        <p className="font-extrabold flex-1">{t('mtStats')}</p>
        <button className={btnGhost} onClick={loadStats}>
          {t('mtStatsRefresh')}</button>
      </div>
      {stats && (stats.available
        ? <div className="space-y-3 mt-3">
            {[['sponsor', t('mtStatsSponsor')],
              ['direct', t('mtStatsDirect')]].map(([key, lbl]) => {
              const inst = stats.instances?.[key];
              if (!inst) return null;
              return <div key={key}>
                <p className="font-bold text-sm">{lbl}</p>
                {inst.available && inst.groups?.length
                  ? <div className="overflow-x-auto"><table className="text-sm mt-1">
                      <thead><tr className="text-muted text-xs">
                        <th className="text-start pe-4">{t('mtStatsGroup')}</th>
                        <th className="text-start pe-4">{t('mtStatsConns')}</th>
                        <th className="text-start">{t('mtStatsTraffic')}</th>
                      </tr></thead>
                      <tbody>{inst.groups.map((g: any) => <tr key={g.group}>
                        <td className="pe-4" dir="ltr">{g.group}</td>
                        <td className="pe-4">{g.current_connections ?? '—'}</td>
                        <td dir="ltr">{g.total_octets != null
                          ? `${(g.total_octets / 1048576).toFixed(1)} MiB`
                          : '—'}</td>
                      </tr>)}</tbody></table></div>
                  : <p className="text-sm text-muted">{t('mtStatsUnavailable')}</p>}
              </div>;
            })}
          </div>
        : <p className="text-sm text-muted mt-2">{t('mtStatsUnavailable')}</p>)}
      <p className="text-xs text-muted leading-relaxed mt-3">{t('mtStatsNote')}</p>
    </Card>
    <Card>
      <p className="font-extrabold">{t('sponsorHashGen')}</p>
      <p className="text-sm text-muted leading-relaxed mt-2">{t('sponsorHashGenHint')}</p>
      {genHash && <div className="flex items-center gap-2 mt-3">
        <code className="text-sm font-bold break-all flex-1" dir="ltr">{genHash}</code>
        <CopyBtn text={genHash} small />
      </div>}
      <div className="flex flex-wrap gap-2 mt-3">
        <button className={btnPrimary} onClick={generateHash}>
          {genHash ? t('sponsorHashRegenerate') : t('sponsorHashGenerate')}</button>
        {genHash && <button className={btnGhost}
          onClick={() => setForm({ name: '', username: '', adtag: '',
            secret: genHash, enabled: true, apply_to_all: false })}>
          {t('sponsorHashUseNew')}</button>}
      </div>
    </Card>
    {actionError && <ErrorBox error={actionError} />}
    {channels.length === 0 ? <Card><Empty /></Card> :
      <div className="grid md:grid-cols-2 gap-3 sm:gap-4">
        {channels.map(c => <Card key={c.id}>
          <div className="flex items-center gap-2">
            <p className="font-extrabold truncate flex-1" dir="auto">{c.name}</p>
            {statusBadge(c)}
          </div>
          {c.username && <p className="text-xs text-muted mt-1" dir="ltr">
            @{c.username}{c.apply_to_all ? ` · ${t('sponsorApplyAll')}` : ''}</p>}
          <p className="text-xs text-muted mt-2">{t('sponsorSecret')}</p>
          <div className="flex items-center gap-2">
            <code className="text-[11px] break-all flex-1" dir="ltr">{c.secret}</code>
            <CopyBtn text={c.secret} small />
          </div>
          <p className="text-xs text-muted mt-2">{t('sponsorFullSecret')}</p>
          <div className="flex items-center gap-2">
            <code className="text-[11px] break-all flex-1" dir="ltr">{c.full_secret}</code>
            <CopyBtn text={c.full_secret} small />
          </div>
          {c.proxy_link && <>
            <p className="text-xs text-muted mt-2">{t('sponsorProxyLink')}</p>
            <div className="flex items-center gap-2">
              <code className="text-[11px] break-all flex-1" dir="ltr">{c.proxy_link}</code>
              <CopyBtn text={c.proxy_link} small />
              <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
                onClick={() => setQr(c.proxy_link)}>{t('qr')}</button>
            </div></>}
          <p className="text-xs text-muted mt-2">
            {t('sponsorAssigned')}: {c.assigned_users?.length
              ? c.assigned_users.map((u: any) => u.username).join('، ')
              : (c.apply_to_all ? t('sponsorApplyAll') : '—')}
          </p>
          <div className="flex flex-wrap gap-1.5 mt-3">
            <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
              onClick={() => setForm({ id: c.id, name: c.name,
                username: c.username, adtag: '', enabled: c.enabled,
                apply_to_all: c.apply_to_all,
                adtag_configured: c.adtag_configured })}>{t('edit')}</button>
            <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
              onClick={() => setAssign({ id: c.id,
                ids: new Set((c.assigned_users ?? []).map((u: any) => u.id)) })}>
              {t('sponsorSelected')}</button>
            <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
              onClick={() => run(() => api.put(`/sponsor-channels/${c.id}`,
                { enabled: !c.enabled }))}>
              {c.enabled ? t('disable') : t('enable')}</button>
            <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`}
              onClick={() => setConfirm({ msg: t('sponsorRotateWarn'),
                fn: async () => {
                  await api.post(`/sponsor-channels/${c.id}/rotate-secret`);
                } })}>{t('sponsorRotateSecret')}</button>
            <button className={`${btnDanger} !px-2.5 !py-1.5 text-xs`}
              onClick={() => setConfirm({ msg: t('confirm'),
                fn: async () => { await api.del(`/sponsor-channels/${c.id}`); } })}>
              {t('del')}</button>
          </div>
        </Card>)}
      </div>}
    {showGuide && <Card>
      <p className="font-extrabold mb-3">{t('sponsorGuide')}</p>
      <div className="space-y-4">
        {guide.map(([title, body]) => <div key={title}>
          <p className="font-bold text-sm">{title}</p>
          <p className="text-sm text-muted leading-relaxed mt-1">{body}</p>
        </div>)}
      </div>
    </Card>}
    {form && <Modal title={form.id ? t('edit') : t('sponsorNew')}
      onClose={() => setForm(null)}>
      <div className="space-y-3">
        <div><label className={label}>{t('sponsorChannelName')}</label>
          <input className={input} value={form.name}
            onChange={e => setForm({ ...form, name: e.target.value })} /></div>
        <div><label className={label}>{t('sponsorUsername')}</label>
          <input className={input} dir="ltr" value={form.username}
            onChange={e => setForm({ ...form, username: e.target.value })} /></div>
        {!form.id && <div><label className={label}>{t('sponsorHashManual')}</label>
          <input className={input} dir="ltr" value={form.secret ?? ''}
            placeholder={t('sponsorHashAuto')}
            onChange={e => setForm({ ...form, secret: e.target.value })} />
          <p className="text-xs text-muted mt-1">{t('sponsorHashManualHint')}</p></div>}
        <div><label className={label}>{t('adtag')}</label>
          <input className={input} dir="ltr" value={form.adtag}
            placeholder={form.adtag_configured ? '•••••••• (saved)' : ''}
            onChange={e => setForm({ ...form, adtag: e.target.value })} />
          <p className="text-xs text-muted mt-1">{t('sponsorHint')}</p></div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={!!form.apply_to_all}
            onChange={e => setForm({ ...form, apply_to_all: e.target.checked })} />
          {t('sponsorApplyAll')}</label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.enabled !== false}
            onChange={e => setForm({ ...form, enabled: e.target.checked })} />
          {t('enabled')}</label>
        <div className="flex gap-2">
          <button className={btnPrimary} onClick={save}>{t('save')}</button>
          <button className={btnGhost} onClick={() => setForm(null)}>{t('cancel')}</button>
        </div>
      </div>
    </Modal>}
    {assign && <Modal title={t('sponsorSelected')} onClose={() => setAssign(null)}>
      <div className="space-y-2 max-h-[50vh] overflow-y-auto">
        {users.length === 0 && <p className="text-sm text-muted">{t('sponsorNoUsers')}</p>}
        {users.map(u => <label key={u.id}
          className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={assign.ids.has(u.id)}
            onChange={e => {
              const ids = new Set(assign.ids);
              if (e.target.checked) ids.add(u.id); else ids.delete(u.id);
              setAssign({ ...assign, ids });
            }} />
          <span dir="auto">{u.username}</span>
          {u.channel_id && u.channel_id !== assign.id &&
            <span className="text-xs text-faint">({t('sponsorAssigned')})</span>}
          {u.sponsor_enabled === false &&
            <span className="text-xs text-warning">({t('sponsorUserOptedOut')})</span>}
        </label>)}
      </div>
      <div className="flex gap-2 mt-3">
        <button className={btnPrimary} onClick={() => run(async () => {
          await api.put(`/sponsor-channels/${assign.id}/assignments`,
            { user_ids: [...assign.ids] });
          setAssign(null);
        })}>{t('sponsorSaveAssign')}</button>
        <button className={btnGhost} onClick={() => setAssign(null)}>{t('cancel')}</button>
      </div>
    </Modal>}
    {qr && <Modal title={t('qr')} onClose={() => setQr(null)}><Qr value={qr} /></Modal>}
    {confirm && <Confirm message={confirm.msg} onClose={() => setConfirm(null)}
      onOk={async () => { const f = confirm.fn; setConfirm(null); await run(f); }} />}
  </div>;
}
