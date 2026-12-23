import { useEffect, useState } from 'react';
import { api, unwrap } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Card, btnPrimary, btnGhost, Spinner, ErrorBox, Confirm, errMsg } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const boltBtn = 'bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98]';
const ghostBtn = 'bolt-cut-sm hover:border-accent/60 hover:text-accentText hover:bg-accent/10 hover:shadow-ice active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const headBolt = 'flex items-center gap-2.5 font-extrabold tracking-tight text-text before:h-5 before:w-[3px] before:shrink-0 before:bg-gradient-to-b before:from-primary before:to-accent before:[clip-path:polygon(0_0,100%_0,100%_65%,0_100%)] before:content-[\'\']';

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
  return <div className="space-y-4 sm:space-y-5 max-w-3xl">
    <Card className={cardBolt}>
      <p className="text-sm text-muted">{t('updateHint')}</p>
      <div className="grid grid-cols-2 gap-3 mt-4">
        <div className="bg-gradient-to-b from-panel2/80 to-ink border border-lineSoft shadow-card bolt-cut px-3 py-2.5">
          <p className="text-[11px] text-muted">{t('currentVersion')}</p>
          <p className="text-xl font-extrabold text-accentText" dir="ltr">{data?.current_version ?? '—'}</p>
          {data?.current_commit && <p className="text-[11px] text-muted truncate" dir="ltr">
            {t('updateCommit')}: {String(data.current_commit).slice(0, 12)}</p>}
        </div>
        <div className="bg-gradient-to-b from-panel2/80 to-ink border border-lineSoft shadow-card bolt-cut px-3 py-2.5">
          <p className="text-[11px] text-muted">{t('latestVersion')}</p>
          <p className="text-xl font-extrabold text-primaryText" dir="ltr">
            {check?.latest_version ?? (check?.latest_commit ? String(check.latest_commit).slice(0, 12) : '—')}</p>
          {check?.source === 'branch' && <p className="text-[11px] text-muted" dir="ltr">
            {t('updateLatestCommit')} · {check.branch}</p>}
        </div>
      </div>
      <p className="text-xs text-muted mt-3" dir="ltr">{t('updateRepo')}: github.com/{data?.repo}</p>
      {check && check.update_available === true && check.installable &&
        <p className="text-sm font-extrabold text-primaryText mt-3 bg-primary/10 border border-primary/40 bolt-cut-sm px-3 py-2 shadow-glow">⚡ {t('updateAvailable')}</p>}
      {check && check.update_available === false &&
        <p className="text-sm text-muted mt-3">{t('updateUpToDate')}</p>}
      {check && !check.installable &&
        <p className="text-sm text-warning mt-3">{t('updateNoRelease')}</p>}
      {check?.note && check.installable === false && check.source === 'release' &&
        <p className="text-xs text-muted mt-1" dir="auto">{check.note}</p>}
      <div className="flex flex-wrap gap-2 mt-4">
        <button className={`${btnGhost} ${ghostBtn}`} disabled={busy || running}
          onClick={() => act('/update/check')}>
          {job?.phase === 'checking' ? t('updateChecking') : t('updateCheck')}</button>
        {check?.installable && check?.update_available !== false &&
          <button className={`${btnPrimary} ${boltBtn} max-sm:flex-1`} disabled={busy || running}
            onClick={() => setConfirm(true)}>
            {running ? t('updateRunning') : t('updateApply')}</button>}
      </div>
      {error && <div className="mt-3"><ErrorBox error={error} /></div>}
      {job?.error && <p className="text-sm text-red-300 mt-3 break-words" dir="auto">{job.error}</p>}
    </Card>
    {check?.notes && <Card className={cardBolt}>
      <p className={`${headBolt} mb-2`}>{t('updateNotes')}{check.tag ? ` · ${check.tag}` : ''}</p>
      <pre className="whitespace-pre-wrap text-sm text-muted bg-ink/60 border border-lineSoft bolt-cut p-3.5 leading-relaxed" dir="auto">{check.notes}</pre>
    </Card>}
    {job?.log?.length > 0 && <Card className={cardBolt}>
      <p className={`${headBolt} mb-2`}>{t('updateLog')}</p>
      <pre className="whitespace-pre-wrap text-xs text-accentText bg-ink/80 storm-lines border border-lineSoft bolt-cut p-3.5 leading-relaxed max-h-72 overflow-y-auto" dir="ltr">
        {job.log.join('\n')}</pre>
    </Card>}
    {confirm && <Confirm message={t('updateConfirm')}
      onClose={() => setConfirm(false)}
      onOk={() => { setConfirm(false); act('/update/apply'); }} />}
  </div>;
}
