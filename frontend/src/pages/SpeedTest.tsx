import { useCallback, useEffect, useRef, useState } from 'react';
import { api, unwrap, fmtBytes, fmtDate } from '../lib/api';
import { useI18n, Key } from '../lib/i18n';
import { Card, ErrorBox, btnPrimary, errMsg } from '../lib/ui';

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
    unsupported: ['speedtestUnsupported', 'bg-amber-500/15 text-amber-300 border-amber-500/40'],
    running: ['speedtestRunning', 'bg-sky-500/15 text-sky-300 border-sky-500/40'],
    pending: ['speedtestPending', 'bg-zinc-500/15 text-zinc-300 border-zinc-500/40'],
  };
  const [key, cls] = map[status] ?? map.pending;
  return <span className={`inline-flex px-2 py-0.5 rounded-full border text-xs whitespace-nowrap ${cls}`}>
    {status === 'running' && <span className="w-3 h-3 ms-0 me-1.5 rounded-full border-2 border-current border-t-transparent animate-spin self-center" />}
    {t(key)}</span>;
}

function ResultCard({ item, title }: { item: any; title?: string }) {
  const { t, locale } = useI18n();
  const noteKey = item.note_code ? NOTE_KEYS[item.note_code] : undefined;
  return <Card className="!p-4">
    <div className="flex items-start justify-between gap-3">
      <div className="min-w-0">
        <p className="font-bold text-slate-100 truncate" dir="auto">{title ?? item.name}</p>
        {item.endpoint && <p className="text-[11px] text-muted truncate" dir="ltr">{item.endpoint}</p>}
      </div>
      <StatusBadge status={item.status} />
    </div>
    <div className="grid grid-cols-2 gap-3 mt-4">
      <div className="bg-ink border border-line rounded-md px-3 py-2.5">
        <p className="text-[11px] text-muted">{t('speedtestPing')}</p>
        <p className="text-lg font-extrabold tabular-nums" dir="ltr">
          {item.latency_ms != null ? `${Number(item.latency_ms).toLocaleString(locale)} ms` : '—'}</p>
      </div>
      <div className="bg-ink border border-line rounded-md px-3 py-2.5">
        <p className="text-[11px] text-muted">{t('speedtestDownload')}</p>
        <p className="text-lg font-extrabold tabular-nums text-primaryText" dir="ltr">
          {item.download_mbps != null ? `${Number(item.download_mbps).toLocaleString(locale)} Mbps` : '—'}</p>
      </div>
    </div>
    {item.bytes != null && <p className="text-[11px] text-muted mt-2" dir="auto">
      {fmtBytes(item.bytes, locale)}
      {item.duration_ms != null && <> · {(item.duration_ms / 1000).toLocaleString(locale)}s</>}</p>}
    {noteKey && <p className="text-xs text-amber-200/90 mt-2">{t(noteKey)}</p>}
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

  return <div className="space-y-4">
    <Card>
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex-1 min-w-[220px]">
          <h2 className="font-extrabold text-lg">{t('speedtest')}</h2>
          <p className="text-sm text-muted mt-1">{t('speedtestHint')}</p>
          {job?.tested_with && <p className="text-xs text-muted mt-2">
            {t('speedtestTestedWith')}: <span dir="auto" className="text-slate-200">{job.tested_with}</span>
            {' · '}{t('speedtestNote')}</p>}
          {job?.finished_at && !job.running && <p className="text-xs text-muted mt-1">
            {t('speedtestLastRun')}: {fmtDate(job.finished_at, locale)}</p>}
        </div>
        <button className={btnPrimary} onClick={start} disabled={starting || job?.running}>
          {job?.running ? `${t('speedtestRunning')} ${done}/${items.length}` : `⚡ ${t('speedtestStart')}`}
        </button>
      </div>
      {job?.running && <div className="mt-4 h-2 rounded-full bg-ink border border-line overflow-hidden">
        <div className="h-full bg-primary transition-all duration-500"
          style={{ width: `${items.length ? (done / items.length) * 100 : 5}%` }} />
      </div>}
    </Card>
    {error && <ErrorBox error={error} onRetry={load} />}
    {job?.error && <ErrorBox error={job.error} />}
    {!job?.baseline && items.length === 0 && !job?.running &&
      <Card><p className="text-muted text-sm text-center py-6">{t('speedtestEmpty')}</p></Card>}
    {job?.baseline && <ResultCard item={job.baseline} title={t('speedtestBaseline')} />}
    <div className="grid sm:grid-cols-2 xl:grid-cols-3 gap-4">
      {items.map((item, i) => <ResultCard key={`${item.protocol}-${i}`} item={item} />)}
    </div>
  </div>;
}
