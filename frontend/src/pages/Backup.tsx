import { useState } from 'react';
import { api, listOf, pick, fmtBytes, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Badge, btnGhost, btnPrimary, Card, Confirm, Empty, ErrorBox, Spinner, useFetch, errMsg } from '../lib/ui';

export default function Backup() {
  const { t, locale } = useI18n();
  const [confirm, setConfirm] = useState<null | { msg: string; fn: () => Promise<void> }>(null);
  const [busy, setBusy] = useState(false); const [actionError, setActionError] = useState(''); const [msg, setMsg] = useState('');
  const { data, error, loading, reload } = useFetch(async () => listOf(await api.get('/backups')));
  const run = async (fn: () => Promise<any>) => {
    setBusy(true); setActionError(''); setMsg('');
    try { await fn(); setMsg('✓ ' + t('saved')); await reload(); }
    catch (e) { setActionError(errMsg(e)); } finally { setBusy(false); }
  };
  return <div className="space-y-4">
    <div className="flex items-center gap-3">
      <button className={btnPrimary} disabled={busy} onClick={() => run(() => api.post('/backups'))}>
        {busy ? '…' : '+ ' + t('createBackup')}</button>
      {msg && <span className="text-sm text-neon">{msg}</span>}
    </div>
    {actionError && <ErrorBox error={actionError} />}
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
              <td className="p-3 font-medium break-all" dir="ltr">{pick(b, 'name', 'filename', 'file') ?? id}</td>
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
