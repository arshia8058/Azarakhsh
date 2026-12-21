import { useEffect, useState } from 'react';
import { api, listOf, pick, fmtBytes, fmtDate, unwrap } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnGhost, btnPrimary, Card, Confirm, Empty, ErrorBox, Spinner, useFetch, errMsg, input, label } from '../lib/ui';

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
  return <div className="space-y-4">
    <div className="flex items-center gap-3">
      <button className={btnPrimary} disabled={busy} onClick={() => run(() => api.post('/backups'))}>
        {busy ? '…' : '+ ' + t('createBackup')}</button>
      {msg && <span className="text-sm text-success">{msg}</span>}
    </div>
    {actionError && <ErrorBox error={actionError} />}
    <Card>
      <h3 className="font-bold mb-3">{t('backupSchedule')}</h3>
      <div className="flex flex-wrap items-end gap-4">
        <label className="flex items-center gap-2 text-sm cursor-pointer pb-2.5">
          <input type="checkbox" checked={schedEnabled}
            onChange={e => setSchedEnabled(e.target.checked)} />
          {t('enabled')}
        </label>
        <div>
          <label className={label}>{t('backupInterval')}</label>
          <input className={`${input} !w-28`} type="number" min="1" max="720" dir="ltr"
            value={intervalHours} onChange={e => setIntervalHours(e.target.value)} />
        </div>
        <div>
          <label className={label}>{t('backupRetention')}</label>
          <input className={`${input} !w-28`} type="number" min="1" max="100" dir="ltr"
            value={retentionCount} onChange={e => setRetentionCount(e.target.value)} />
        </div>
        <button className={btnPrimary} disabled={busy} onClick={saveSchedule}>{t('save')}</button>
      </div>
      <p className="text-xs text-muted mt-3">
        {t('lastBackupRun')}: {settingsData?.backup_last_run_at
          ? fmtDate(settingsData.backup_last_run_at, locale) : '—'}
        {settingsData?.backup_encryption_configured
          ? <> · 🔒 {t('backupEncrypted')}</> : null}
      </p>
    </Card>
    <Card className="!p-0 overflow-hidden">
      {loading ? <Spinner /> : error ? <div className="p-4"><ErrorBox error={error} onRetry={reload} /></div>
      : (data ?? []).length === 0 ? <Empty /> : <div className="overflow-x-auto">
        <table className="w-full text-sm min-w-[620px]">
          <thead><tr className="text-muted text-xs border-b border-line">
            {[t('name'), t('date'), t('size'), t('status'), t('actions')].map(h =>
              <th key={h} className="p-3 font-medium text-start">{h}</th>)}
          </tr></thead>
          <tbody>{(data ?? []).map((b: any) => {
            const id = b.id ?? b.name;
            const downloadUrl = pick(b, 'download_url', 'url') ?? `/api/backups/${encodeURIComponent(id)}/download`;
            return <tr key={id} className="border-b border-line/60 hover:bg-panel2/60">
              <td className="p-3 font-medium break-all" dir="ltr">{pick(b, 'name', 'filename', 'file') ?? id}
                {b.kind === 'scheduled' && <span className="text-primaryText text-xs"> · {t('scheduled')}</span>}
                {b.encrypted && <span className="text-xs"> · 🔒 {t('encrypted')}</span>}
              </td>
              <td className="p-3 text-xs">{fmtDate(pick(b, 'created_at', 'date', 'time'), locale)}</td>
              <td className="p-3" dir="ltr">{fmtBytes(pick(b, 'size_bytes', 'size'), locale)}</td>
              <td className="p-3">{pick(b, 'status') ? <Badge value={String(b.status)} /> : '—'}</td>
              <td className="p-3"><div className="flex gap-1">
                <a className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} href={downloadUrl} download>{t('download')}</a>
                <button className={`${btnGhost} !px-2.5 !py-1.5 text-xs`} disabled={busy}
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
