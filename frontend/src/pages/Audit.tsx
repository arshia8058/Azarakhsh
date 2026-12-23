import { useState } from 'react';
import { api, listOf, pick, num, unwrap, fmtDate } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { btnGhost, Card, Empty, ErrorBox, input, Spinner, useFetch } from '../lib/ui';

// AZARAKHSH identity (part C): obsidian surfaces, amber bolt primary,
// ice-blue (accent token) secondary, bolt-cut corners. Token-based only,
// so the global palette redefinition flows through these pages.
const ghostBtn = 'bolt-cut-sm hover:border-accent/60 hover:text-accentText hover:bg-accent/10 hover:shadow-ice active:scale-[.98]';
const cardBolt = 'relative overflow-hidden bolt-cut-lg bg-gradient-to-b from-panel2/60 via-panel to-panel before:pointer-events-none before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:z-10 before:bg-gradient-to-l before:from-primary before:via-accent before:to-transparent before:content-[\'\']';
const fieldBolt = 'bolt-cut-sm bg-ink/70 hover:border-accent/50 focus:!border-accent';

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
  return <div className="space-y-4 sm:space-y-5">
    <input className={`${input} ${fieldBolt} w-full sm:max-w-sm`} placeholder={t('search')} value={search}
      onChange={e => { setSearch(e.target.value); setPage(1); }} />
    <Card className={`${cardBolt} !p-0 overflow-hidden`}>
      {loading ? <Spinner /> : error ? <div className="p-4"><ErrorBox error={error} onRetry={reload} /></div>
      : rows.length === 0 ? <Empty /> : <>
        <div className="overflow-x-auto"><table className="w-full text-sm min-w-[640px]">
          <thead><tr className="text-muted text-xs border-b border-line bg-ink/60">
            {[t('time'), t('event'), t('actor'), t('details')].map(h =>
              <th key={h} className="p-3 font-medium text-start">{h}</th>)}
          </tr></thead>
          <tbody>{rows.map((e: any, i: number) =>
            <tr key={e.id ?? i} className="border-b border-lineSoft hover:bg-accent/10">
              <td className="p-3 text-xs text-muted whitespace-nowrap">{fmtDate(pick(e, 'created_at', 'time', 'at'), locale)}</td>
              <td className="p-3 font-bold text-accentText" dir="auto">{pick(e, 'type', 'action', 'event') ?? '—'}</td>
              <td className="p-3" dir="auto">{pick(e, 'actor', 'admin', 'username', 'user') ?? '—'}</td>
              <td className="p-3 text-muted break-all">{String(pick(e, 'message', 'detail', 'details', 'description') ??
                (e.metadata ? JSON.stringify(e.metadata) : '—'))}</td>
            </tr>)}</tbody>
        </table></div>
        <div className="flex flex-wrap items-center justify-between gap-2 p-3 text-sm border-t border-lineSoft bg-ink/40">
          <span className="text-muted">{t('page')} {page.toLocaleString(locale)} {t('of')} {pages.toLocaleString(locale)}</span>
          <div className="flex gap-2">
            <button className={`${btnGhost} ${ghostBtn}`} disabled={page <= 1} onClick={() => setPage(page - 1)}>{t('prev')}</button>
            <button className={`${btnGhost} ${ghostBtn}`} disabled={page >= pages} onClick={() => setPage(page + 1)}>{t('next')}</button>
          </div>
        </div>
      </>}
    </Card>
  </div>;
}
