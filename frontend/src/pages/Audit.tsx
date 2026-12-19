import { useState } from 'react';
import { api, listOf, pick, num, unwrap, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { btnGhost, Card, Empty, ErrorBox, input, Spinner, useFetch } from '../lib/ui';

const PER_PAGE = 30;
export default function Audit() {
  const { t, locale } = useI18n();
  const [page, setPage] = useState(1); const [search, setSearch] = useState('');
  const { data, error, loading, reload } = useFetch(async () => {
    const q = new URLSearchParams({ page: String(page), per_page: String(PER_PAGE) });
    if (search) q.set('search', search);
    try { return await api.get(`/audit?${q}`); }
    catch (e: any) { if (e?.status === 404) return api.get(`/events?${q}`); throw e; }
  }, [page, search]);
  const rows = listOf(data);
  const total = num(pick(unwrap(data ?? {}), 'total', 'total_count', 'count')) ?? rows.length;
  const pages = Math.max(1, Math.ceil(total / PER_PAGE));
  return <div className="space-y-4">
    <input className={`${input} max-w-sm`} placeholder={t('search')} value={search}
      onChange={e => { setSearch(e.target.value); setPage(1); }} />
    <Card className="!p-0 overflow-hidden">
      {loading ? <Spinner /> : error ? <div className="p-4"><ErrorBox error={error} onRetry={reload} /></div>
      : rows.length === 0 ? <Empty /> : <>
        <div className="overflow-x-auto"><table className="w-full text-sm min-w-[640px]">
          <thead><tr className="text-muted text-xs border-b border-line">
            {[t('time'), t('event'), t('actor'), t('details')].map(h =>
              <th key={h} className="p-3 font-medium text-start">{h}</th>)}
          </tr></thead>
          <tbody>{rows.map((e: any, i: number) =>
            <tr key={e.id ?? i} className="border-b border-line/60 hover:bg-panel2/60">
              <td className="p-3 text-xs text-muted whitespace-nowrap">{fmtDate(pick(e, 'created_at', 'time', 'at'), locale)}</td>
              <td className="p-3 font-medium">{pick(e, 'type', 'action', 'event') ?? '—'}</td>
              <td className="p-3" dir="auto">{pick(e, 'actor', 'admin', 'username', 'user') ?? '—'}</td>
              <td className="p-3 text-muted break-all">{String(pick(e, 'message', 'detail', 'details', 'description') ??
                (e.metadata ? JSON.stringify(e.metadata) : '—'))}</td>
            </tr>)}</tbody>
        </table></div>
        <div className="flex items-center justify-between p-3 text-sm">
          <span className="text-muted">{t('page')} {page.toLocaleString(locale)} {t('of')} {pages.toLocaleString(locale)}</span>
          <div className="flex gap-2">
            <button className={btnGhost} disabled={page <= 1} onClick={() => setPage(page - 1)}>{t('prev')}</button>
            <button className={btnGhost} disabled={page >= pages} onClick={() => setPage(page + 1)}>{t('next')}</button>
          </div>
        </div>
      </>}
    </Card>
  </div>;
}
