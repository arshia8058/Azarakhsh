import { useEffect, useState } from 'react';
import { api, unwrap } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Card, btnPrimary, btnGhost, Spinner, ErrorBox, Confirm, errMsg } from '../lib/ui';

export default function Update() {
  const { t } = useI18n();
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);

  const load = async () => {
    try { setData(unwrap(await api.get('/update/status'))); }
    catch (e) { setError(errMsg(e)); }
  };
  useEffect(() => { load(); }, []);
  const running = data?.job?.running;
  useEffect(() => {
    if (!running) return;
    const id = setInterval(load, 2000);
    return () => clearInterval(id);
  }, [running]);

  const act = async (path: string) => {
    setBusy(true); setError(null);
    try { setData(unwrap(await api.post(path))); }
    catch (e) { setError(errMsg(e)); }
    finally { setBusy(false); }
  };

  if (!data && !error) return <div className="grid place-items-center py-16"><Spinner /></div>;
  const check = data?.job?.check;
  const job = data?.job;
  return <div className="space-y-4 max-w-3xl">
    <Card>
      <p className="text-sm text-muted">{t('updateHint')}</p>
      <div className="grid grid-cols-2 gap-3 mt-4">
        <div className="bg-ink border border-line rounded-xl px-3 py-2.5">
          <p className="text-[11px] text-muted">{t('currentVersion')}</p>
          <p className="text-lg font-extrabold" dir="ltr">{data?.current_version ?? '—'}</p>
          {data?.current_commit && <p className="text-[11px] text-muted truncate" dir="ltr">
            {t('updateCommit')}: {String(data.current_commit).slice(0, 12)}</p>}
        </div>
        <div className="bg-ink border border-line rounded-xl px-3 py-2.5">
          <p className="text-[11px] text-muted">{t('latestVersion')}</p>
          <p className="text-lg font-extrabold" dir="ltr">
            {check?.latest_version ?? (check?.latest_commit ? String(check.latest_commit).slice(0, 12) : '—')}</p>
          {check?.source === 'branch' && <p className="text-[11px] text-muted" dir="ltr">
            {t('updateLatestCommit')} · {check.branch}</p>}
        </div>
      </div>
      <p className="text-xs text-muted mt-3" dir="ltr">{t('updateRepo')}: github.com/{data?.repo}</p>
      {check && check.update_available === true && check.installable &&
        <p className="text-sm font-bold text-primaryText mt-3">⚡ {t('updateAvailable')}</p>}
      {check && check.update_available === false &&
        <p className="text-sm text-muted mt-3">{t('updateUpToDate')}</p>}
      {check && !check.installable &&
        <p className="text-sm text-warning mt-3">{t('updateNoRelease')}</p>}
      {check?.note && check.installable === false && check.source === 'release' &&
        <p className="text-xs text-muted mt-1" dir="auto">{check.note}</p>}
      <div className="flex flex-wrap gap-2 mt-4">
        <button className={btnGhost} disabled={busy || running}
          onClick={() => act('/update/check')}>
          {job?.phase === 'checking' ? t('updateChecking') : t('updateCheck')}</button>
        {check?.installable && check?.update_available !== false &&
          <button className={btnPrimary} disabled={busy || running}
            onClick={() => setConfirm(true)}>
            {running ? t('updateRunning') : t('updateApply')}</button>}
      </div>
      {error && <div className="mt-3"><ErrorBox error={error} /></div>}
      {job?.error && <p className="text-sm text-red-300 mt-3 break-words" dir="auto">{job.error}</p>}
    </Card>
    {check?.notes && <Card>
      <p className="font-bold mb-2">{t('updateNotes')}{check.tag ? ` · ${check.tag}` : ''}</p>
      <pre className="whitespace-pre-wrap text-sm text-muted" dir="auto">{check.notes}</pre>
    </Card>}
    {job?.log?.length > 0 && <Card>
      <p className="font-bold mb-2">{t('updateLog')}</p>
      <pre className="whitespace-pre-wrap text-xs text-muted max-h-72 overflow-y-auto" dir="ltr">
        {job.log.join('\n')}</pre>
    </Card>}
    {confirm && <Confirm message={t('updateConfirm')}
      onClose={() => setConfirm(false)}
      onOk={() => { setConfirm(false); act('/update/apply'); }} />}
  </div>;
}
