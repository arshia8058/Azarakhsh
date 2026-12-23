import { useCallback, useEffect, useRef, useState } from 'react';
import { api, unwrap, fmtBytes, fmtDate } from '../lib/api';
import { useI18n, Key } from '../lib/i18n';
import { Card, ErrorBox, btnPrimary, errMsg } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const boltBtn = 'bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const headBolt = 'flex items-center gap-2.5 font-extrabold tracking-tight text-text before:h-5 before:w-[3px] before:shrink-0 before:bg-gradient-to-b before:from-primary before:to-accent before:[clip-path:polygon(0_0,100%_0,100%_65%,0_100%)] before:content-[\'\']';

const NOTE_KEYS: Record<string, Key> = {
  loopback_fallback: 'speedtestLoopback',
  no_singbox: 'speedtestNoSingbox',
  no_plugin: 'speedtestNoPlugin',
  wg_unsupported: 'speedtestWg',
  mtproto_unsupported: 'speedtestMtproto',
  no_user: 'speedtestNoUser',
  xhttp_unsupported: 'speedtestXhttp',
  speed_limited: 'speedtestSpeedLimited',
};

function StatusBadge({ status }: { status: string }) {
  const { t } = useI18n();
  const map: Record<string, [Key, string]> = {
    ok: ['speedtestOk', 'bg-success/15 text-success border-success/40'],
    error: ['speedtestError', 'bg-red-500/15 text-red-300 border-red-500/40'],
    unsupported: ['speedtestUnsupported', 'bg-warning/15 text-warning border-warning/40'],
    running: ['speedtestRunning', 'bg-accent/15 text-accentText border-accent/40 shadow-ice'],
    pending: ['speedtestPending', 'bg-panel2 text-muted border-line'],
  };
  const [key, cls] = map[status] ?? map.pending;
  return <span className={`inline-flex items-center px-2.5 py-1 bolt-cut-sm border text-xs font-bold whitespace-nowrap ${cls}`}>
    {status === 'running' && <span className="w-3 h-3 ms-0 me-1.5 rounded-full border-2 border-current border-t-transparent animate-spin self-center" />}
    {t(key)}</span>;
}

function ResultCard({ item, title }: { item: any; title?: string }) {
  const { t, locale } = useI18n();
  const noteKey = item.note_code ? NOTE_KEYS[item.note_code] : undefined;
  return <Card className={`${cardBolt} !p-4`}>
    <div className="flex items-start justify-between gap-3">
      <div className="min-w-0">
        <p className={`${headBolt} text-text truncate`} dir="auto">{title ?? item.name}</p>
        {item.endpoint && <p className="text-[11px] text-muted truncate" dir="ltr">{item.endpoint}</p>}
      </div>
      <StatusBadge status={item.status} />
    </div>
    <div className="grid grid-cols-2 gap-3 mt-4">
      <div className="bg-gradient-to-b from-panel2/80 to-ink border border-lineSoft shadow-card bolt-cut px-3 py-2.5">
        <p className="text-[11px] text-muted">{t('speedtestPing')}</p>
        <p className="text-lg font-extrabold tabular-nums text-accentText" dir="ltr">
          {item.latency_ms != null ? `${Number(item.latency_ms).toLocaleString(locale)} ms` : '—'}</p>
      </div>
      <div className="bg-gradient-to-b from-panel2/80 to-ink border border-lineSoft shadow-card bolt-cut px-3 py-2.5">
        <p className="text-[11px] text-muted">{t('speedtestDownload')}</p>
        <p className="text-lg font-extrabold tabular-nums text-primaryText" dir="ltr">
          {item.download_mbps != null ? `${Number(item.download_mbps).toLocaleString(locale)} Mbps` : '—'}</p>
      </div>
    </div>
    {item.bytes != null && <p className="text-[11px] text-muted mt-2" dir="auto">
      {fmtBytes(item.bytes, locale)}
      {item.duration_ms != null && <> · {(item.duration_ms / 1000).toLocaleString(locale)}s</>}</p>}
    {noteKey && <p className="text-xs text-warning/90 mt-2">{t(noteKey)}</p>}
    {item.error && <p className="text-xs text-red-300 mt-2 break-words" dir="ltr">{item.error}</p>}
  </Card>;
}

export default function SpeedTest() {
  const { t, locale } = useI18n();
  const [job, setJob] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const timer = useRef<number | null>(null);

  const load = useCallback(async () => {
    try { setJob(unwrap(await api.get('/speedtest'))); }
    catch (e) { setError(errMsg(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  // Poll while a test runs so each config result appears as it lands.
  useEffect(() => {
    if (!job?.running) return;
    timer.current = window.setInterval(load, 1500);
    return () => { if (timer.current) window.clearInterval(timer.current); };
  }, [job?.running, load]);

  const start = async () => {
    setStarting(true); setError(null);
    try { setJob(unwrap(await api.post('/speedtest'))); }
    catch (e) { setError(errMsg(e)); await load(); }
    finally { setStarting(false); }
  };

  const items: any[] = job?.items ?? [];
  const done = items.filter(i => !['pending', 'running'].includes(i.status)).length;

  return <div className="space-y-4 sm:space-y-5">
    <Card className={cardBolt}>
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex-1 min-w-[220px]">
          <h2 className={`${headBolt} text-lg`}><span aria-hidden className="text-primaryText">⚡</span>{t('speedtest')}</h2>
          <p className="text-sm text-muted mt-1">{t('speedtestHint')}</p>
          {job?.tested_with && <p className="text-xs text-muted mt-2">
            {t('speedtestTestedWith')}: <span dir="auto" className="text-text">{job.tested_with}</span>
            {' · '}{t('speedtestNote')}</p>}
          {job?.finished_at && !job.running && <p className="text-xs text-muted mt-1">
            {t('speedtestLastRun')}: {fmtDate(job.finished_at, locale)}</p>}
        </div>
        <button className={`${btnPrimary} ${boltBtn} max-sm:w-full !px-6 !py-3 text-base`} onClick={start} disabled={starting || job?.running}>
          {job?.running ? `${t('speedtestRunning')} ${done}/${items.length}` : `⚡ ${t('speedtestStart')}`}
        </button>
      </div>
      {job?.running && <div className="mt-4 h-2.5 bolt-cut-sm bg-ink border border-lineSoft overflow-hidden">
        <div className="h-full bg-gradient-to-l from-primary to-accent shadow-glow transition-all duration-500"
          style={{ width: `${items.length ? (done / items.length) * 100 : 5}%` }} />
      </div>}
    </Card>
    {error && <ErrorBox error={error} onRetry={load} />}
    {job?.error && <ErrorBox error={job.error} />}
    {!job?.baseline && items.length === 0 && !job?.running &&
      <Card className={cardBolt}><p className="text-muted text-sm text-center py-6">{t('speedtestEmpty')}</p></Card>}
    {job?.baseline && <ResultCard item={job.baseline} title={t('speedtestBaseline')} />}
    <div className="grid sm:grid-cols-2 xl:grid-cols-3 gap-4 sm:gap-5">
      {items.map((item, i) => <ResultCard key={`${item.protocol}-${i}`} item={item} />)}
    </div>
  </div>;
}
