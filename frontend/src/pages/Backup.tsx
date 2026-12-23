import { useEffect, useState } from 'react';
import { api, listOf, pick, fmtBytes, fmtDate, unwrap } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnGhost, btnPrimary, Card, Confirm, Empty, ErrorBox, Spinner, useFetch, errMsg, input, label } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const boltBtn = 'bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98]';
const ghostBtn = 'bolt-cut-sm hover:border-accent/60 hover:text-accentText hover:bg-accent/10 hover:shadow-ice active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const headBolt = 'flex items-center gap-2.5 font-extrabold tracking-tight text-text before:h-5 before:w-[3px] before:shrink-0 before:bg-gradient-to-b before:from-primary before:to-accent before:[clip-path:polygon(0_0,100%_0,100%_65%,0_100%)] before:content-[\'\']';
const fieldBolt = 'bolt-cut-sm bg-ink/70 hover:border-accent/50 focus:!border-accent';

export default function Backup() {
  const { t, locale } = useI18n();
  const [confirm, setConfirm] = useState<null | { msg: string; fn: () => Promise<void> }>(null);
  const [busy, setBusy] = useState(false); const [actionError, setActionError] = useState(''); const [msg, setMsg] = useState('');
  const { data, error, loading, reload } = useFetch(async () => listOf(await api.get('/backups')));
  const { data: settingsData, reload: reloadSettings } =
    useFetch(async () => unwrap(await api.get('/settings')));
  const [schedEnabled, setSchedEnabled] = useState(false);
  const [intervalHours, setIntervalHours] = useState('24');
  const [retentionCount, setRetentionCount] = useState('7');
  useEffect(() => {
    if (!settingsData) return;
    setSchedEnabled(Boolean(settingsData.backup_schedule_enabled));
    setIntervalHours(String(settingsData.backup_interval_hours ?? 24));
    setRetentionCount(String(settingsData.backup_retention_count ?? 7));
  }, [settingsData]);
  const saveSchedule = async () => {
    setBusy(true); setActionError(''); setMsg('');
    try {
      await api.put('/settings', {
        backup_schedule_enabled: schedEnabled,
        backup_interval_hours: Number(intervalHours || 24),
        backup_retention_count: Number(retentionCount || 7),
      });
      setMsg('✓ ' + t('saved')); await reloadSettings();
    } catch (e) { setActionError(errMsg(e)); } finally { setBusy(false); }
  };
  const run = async (fn: () => Promise<any>) => {
    setBusy(true); setActionError(''); setMsg('');
    try { await fn(); setMsg('✓ ' + t('saved')); await reload(); }
    catch (e) { setActionError(errMsg(e)); } finally { setBusy(false); }
  };
  return <div className="space-y-4 sm:space-y-5">
    <div className="flex flex-wrap items-center gap-3">
      <button className={`${btnPrimary} ${boltBtn} max-sm:w-full`} disabled={busy} onClick={() => run(() => api.post('/backups'))}>
        {busy ? '…' : '+ ' + t('createBackup')}</button>
      {msg && <span className="text-sm text-success">{msg}</span>}
    </div>
    {actionError && <ErrorBox error={actionError} />}
    <Card className={cardBolt}>
      <h3 className={`${headBolt} mb-3`}>{t('backupSchedule')}</h3>
      <div className="flex flex-wrap items-end gap-4">
        <label className="flex items-center gap-2 text-sm cursor-pointer pb-2.5">
          <input type="checkbox" checked={schedEnabled}
            onChange={e => setSchedEnabled(e.target.checked)} />
          {t('enabled')}
        </label>
        <div>
          <label className={label}>{t('backupInterval')}</label>
          <input className={`${input} ${fieldBolt} !w-28`} type="number" min="1" max="720" dir="ltr"
            value={intervalHours} onChange={e => setIntervalHours(e.target.value)} />
        </div>
        <div>
          <label className={label}>{t('backupRetention')}</label>
          <input className={`${input} ${fieldBolt} !w-28`} type="number" min="1" max="100" dir="ltr"
            value={retentionCount} onChange={e => setRetentionCount(e.target.value)} />
        </div>
        <button className={`${btnPrimary} ${boltBtn} max-sm:w-full`} disabled={busy} onClick={saveSchedule}>{t('save')}</button>
      </div>
      <p className="text-xs text-muted mt-3">
        {t('lastBackupRun')}: {settingsData?.backup_last_run_at
          ? fmtDate(settingsData.backup_last_run_at, locale) : '—'}
        {settingsData?.backup_encryption_configured
          ? <> · 🔒 {t('backupEncrypted')}</> : null}
      </p>
    </Card>
    <Card className={`${cardBolt} !p-0 overflow-hidden`}>
      {loading ? <Spinner /> : error ? <div className="p-4"><ErrorBox error={error} onRetry={reload} /></div>
      : (data ?? []).length === 0 ? <Empty /> : <div className="overflow-x-auto">
        <table className="w-full text-sm min-w-[620px]">
          <thead><tr className="text-muted text-xs border-b border-line bg-ink/60">
            {[t('name'), t('date'), t('size'), t('status'), t('actions')].map(h =>
              <th key={h} className="p-3 font-medium text-start">{h}</th>)}
          </tr></thead>
          <tbody>{(data ?? []).map((b: any) => {
            const id = b.id ?? b.name;
            const downloadUrl = pick(b, 'download_url', 'url') ?? `/api/backups/${encodeURIComponent(id)}/download`;
            return <tr key={id} className="border-b border-lineSoft hover:bg-accent/10">
              <td className="p-3 font-semibold break-all" dir="ltr">{pick(b, 'name', 'filename', 'file') ?? id}
                {b.kind === 'scheduled' && <span className="text-primaryText text-xs"> · {t('scheduled')}</span>}
                {b.encrypted && <span className="text-xs"> · 🔒 {t('encrypted')}</span>}
              </td>
              <td className="p-3 text-xs">{fmtDate(pick(b, 'created_at', 'date', 'time'), locale)}</td>
              <td className="p-3" dir="ltr">{fmtBytes(pick(b, 'size_bytes', 'size'), locale)}</td>
              <td className="p-3">{pick(b, 'status') ? <Badge value={String(b.status)} /> : '—'}</td>
              <td className="p-3"><div className="flex gap-1">
                <a className={`${btnGhost} ${ghostBtn} !px-2.5 !py-1.5 text-xs`} href={downloadUrl} download>{t('download')}</a>
                <button className={`${btnGhost} ${ghostBtn} !px-2.5 !py-1.5 text-xs`} disabled={busy}
                  onClick={() => setConfirm({ msg: `${t('restore')}: ${pick(b, 'name', 'filename') ?? id}`,
                    fn: async () => run(() => api.post(`/backups/${encodeURIComponent(id)}/restore`)) })}>{t('restore')}</button>
              </div></td>
            </tr>;
          })}</tbody>
        </table>
      </div>}
    </Card>
    {confirm && <Confirm message={confirm.msg} onClose={() => setConfirm(null)} onOk={() => confirm.fn()} />}
  </div>;
}
