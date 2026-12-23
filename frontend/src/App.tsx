import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { api, unwrap, pick, setOnUnauthorized, ApiError } from './lib/api';
import { useI18n, Key } from './lib/i18n';
import { Spinner } from './lib/ui';
import Logo from './lib/Logo';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Users from './pages/Users';
import UserDetail from './pages/UserDetail';
import Protocols from './pages/Protocols';
import Inbounds from './pages/Inbounds';
import Subscriptions from './pages/Subscriptions';
import Server from './pages/Server';
import Backup from './pages/Backup';
import Settings from './pages/Settings';
import Audit from './pages/Audit';
import Operators from './pages/Operators';
import Connections from './pages/Connections';
import SpeedTest from './pages/SpeedTest';
import Update from './pages/Update';
import Sudoku from './pages/Sudoku';
import Sponsor from './pages/Sponsor';

type Route = 'dashboard' | 'users' | 'user' | 'connections' | 'protocols' | 'inbounds' | 'subscriptions' | 'sudoku' | 'sponsor' | 'server' | 'speedtest' | 'update' | 'backup' | 'settings' | 'audit' | 'operators';
export type Role = 'owner' | 'admin' | 'operator' | 'viewer';
const FULL: Role[] = ['owner', 'admin'];

/** One hand-drawn inline SVG per nav item (24px grid, currentColor). */
const ICON_PATHS: Record<string, ReactNode> = {
  dashboard: <><path d="M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z" /></>,
  users: <><circle cx="9" cy="8" r="3.4" /><path d="M3.2 20c.7-3.2 3-4.8 5.8-4.8s5.1 1.6 5.8 4.8M16.4 5.2a3.4 3.4 0 010 5.9M17.9 15.5c1.6.7 2.6 2.1 2.9 4.5" /></>,
  connections: <><circle cx="6" cy="6" r="2.6" /><circle cx="18" cy="9" r="2.6" /><circle cx="9" cy="18" r="2.6" /><path d="M8.3 7.2l7.2 1M7.2 8.4l1 7M11.4 16.4l4.4-5" /></>,
  operators: <><path d="M12 3l7 2.6v5.2c0 4.6-3 7.9-7 9.7-4-1.8-7-5.1-7-9.7V5.6z" /><path d="M9.2 11.6l2 2 3.6-4" /></>,
  protocols: <><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z" /><path d="M12 12l8-4.5M12 12v9M12 12L4 7.5" /></>,
  inbounds: <><path d="M4 5v14M4 12h9" /><path d="M10 7.5L14.5 12 10 16.5" /><path d="M17.5 4.5v15" strokeDasharray="3 3" /></>,
  subscriptions: <><path d="M4 8a2 2 0 012-2h12a2 2 0 012 2v2.5a2.5 2.5 0 000 5V18a2 2 0 01-2 2H6a2 2 0 01-2-2v-2.5a2.5 2.5 0 000-5z" /><path d="M14.5 6v2M14.5 11v2M14.5 16v2" strokeDasharray="0.1 3.4" strokeWidth="2.4" /></>,
  server: <><rect x="4" y="4" width="16" height="6.5" rx="1.6" /><rect x="4" y="13.5" width="16" height="6.5" rx="1.6" /><path d="M7.2 7.2h.01M7.2 16.7h.01M11 7.2h6M11 16.7h6" strokeWidth="2.2" /></>,
  speedtest: <><path d="M4.5 19a9 9 0 1115 0" /><path d="M12 15.5L16.8 8.5" /><circle cx="12" cy="15.5" r="1.6" /><path d="M4.5 19h15" /></>,
  update: <><path d="M20 12a8 8 0 11-2.3-5.7" /><path d="M20.5 3.5v4h-4" /><path d="M12 16.5v-8M8.8 11.5L12 8.3l3.2 3.2" /></>,
  backup: <><ellipse cx="12" cy="5.8" rx="7.5" ry="2.8" /><path d="M4.5 5.8v12.4c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V5.8" /><path d="M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8" /></>,
  audit: <><path d="M7 3.5h10a1 1 0 011 1V21l-3-2-3 2-3-2-3 2V4.5a1 1 0 011-1z" /><path d="M9.5 8.5h5M9.5 12h5M9.5 15.5h3" /></>,
  sudoku: <><rect x="4" y="4" width="16" height="16" rx="2" /><path d="M9.3 4v16M14.7 4v16M4 9.3h16M4 14.7h16" /></>,
  sponsor: <><path d="M21 4L10.5 14.5M21 4l-6.8 17-3.7-6.5L4 10.8z" /></>,
  settings: <><path d="M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1" /><circle cx="15" cy="7" r="2" /><circle cx="9" cy="12" r="2" /><circle cx="17" cy="17" r="2" /></>,
};
function NavIcon({ route, active }: { route: Route; active: boolean }) {
  return <span className={`grid place-items-center w-9 h-9 shrink-0 bolt-cut-sm border transition ${
      active ? 'bg-bolt text-ink border-transparent shadow-glow' : 'bg-panel2/70 border-lineSoft text-muted group-hover:text-accentText group-hover:border-accent/40'}`} aria-hidden="true">
    <svg viewBox="0 0 24 24" className="w-5 h-5" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      {ICON_PATHS[route]}
    </svg>
  </span>;
}

const NAV: { route: Route; key: Key; roles: Role[]; group: Key }[] = [
  { route: 'dashboard', group: 'groupMain', key: 'dashboard', roles: ['owner', 'admin', 'operator', 'viewer'] },
  { route: 'users', group: 'groupMain', key: 'users', roles: ['owner', 'admin', 'operator', 'viewer'] },
  { route: 'connections', group: 'groupMain', key: 'connections', roles: ['owner', 'admin', 'operator'] },
  { route: 'operators', group: 'groupMain', key: 'operators', roles: ['owner'] },
  { route: 'protocols', group: 'groupNetwork', key: 'protocols', roles: FULL },
  { route: 'inbounds', group: 'groupNetwork', key: 'inbounds', roles: FULL },
  { route: 'subscriptions', group: 'groupNetwork', key: 'subscriptions', roles: ['owner', 'admin', 'operator'] },
  { route: 'sudoku', group: 'groupNetwork', key: 'sudoku', roles: FULL },
  { route: 'sponsor', group: 'groupNetwork', key: 'sponsorSection', roles: FULL },
  { route: 'server', group: 'groupSystem', key: 'server', roles: ['owner', 'admin', 'viewer'] },
  { route: 'speedtest', group: 'groupSystem', key: 'speedtest', roles: FULL },
  { route: 'update', group: 'groupSystem', key: 'update', roles: ['owner'] },
  { route: 'backup', group: 'groupSystem', key: 'backup', roles: FULL },
  { route: 'audit', group: 'groupSystem', key: 'audit', roles: FULL },
  { route: 'settings', group: 'groupSystem', key: 'settings', roles: FULL },
];
function routeFromHash(): { route: Route; userId?: string } {
  const h = location.hash.replace(/^#\/?/, '');
  const [head, arg] = h.split('/');
  if (head === 'users' && arg) return { route: 'user', userId: decodeURIComponent(arg) };
  if (NAV.some(n => n.route === head)) return { route: head as Route };
  return { route: 'dashboard' };
}

export default function App() {
  const { t, lang, setLang } = useI18n();
  const [auth, setAuth] = useState<'loading' | 'anon' | 'in'>('loading');
  const [setupNeeded, setSetupNeeded] = useState(false);
  const [admin, setAdmin] = useState<any>(null);
  const [{ route, userId }, setRoute] = useState(routeFromHash);
  const [menuOpen, setMenuOpen] = useState(false);

  const checkAuth = useCallback(async () => {
    try {
      const res = unwrap(await api.get('/auth/me'));
      if (pick(res, 'setup_needed', 'setupNeeded', 'needs_setup')) { setSetupNeeded(true); setAuth('anon'); return; }
      setAdmin(pick(res, 'admin', 'user') ?? res);
      setAuth('in');
    } catch (e) {
      if (e instanceof ApiError) {
        const body = e.body ?? {};
        if (pick(body, 'setup_needed', 'setupNeeded', 'needs_setup') ||
            pick(body?.data ?? {}, 'setup_needed', 'setupNeeded', 'needs_setup')) setSetupNeeded(true);
      }
      setAuth('anon');
    }
  }, []);
  useEffect(() => { checkAuth(); }, [checkAuth]);
  useEffect(() => {
    setOnUnauthorized(() => setAuth('anon'));
    return () => setOnUnauthorized(null);
  }, []);
  useEffect(() => {
    const onHash = () => { setRoute(routeFromHash()); setMenuOpen(false); };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setMenuOpen(false); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [menuOpen]);
  const go = (r: Route, arg?: string | number) => {
    location.hash = r === 'user' ? `/users/${encodeURIComponent(String(arg))}` : `/${r}`;
  };
  const logout = async () => {
    try { await api.post('/auth/logout'); } catch { /* session may already be gone */ }
    setAdmin(null); setAuth('anon');
  };

  if (auth === 'loading') return <div className="min-h-screen grid place-items-center storm-lines">
    <div className="text-center"><div className="flex justify-center animate-boltPulse"><Logo size={64} /></div><Spinner /></div>
  </div>;
  if (auth === 'anon') return <Login setupNeeded={setupNeeded}
    onDone={(a) => { setAdmin(a); setSetupNeeded(false); setAuth('in'); }} />;

  const role: Role = (['owner', 'admin', 'operator', 'viewer'].includes(admin?.role) ? admin.role : 'owner') as Role;
  const nav = NAV.filter(n => n.roles.includes(role));
  const activeNav = route === 'user' ? 'users' : route;
  const allowed = route === 'user' || nav.some(n => n.route === route);
  const shownRoute: Route = allowed ? route : 'dashboard';
  const title = NAV.find(n => n.route === (shownRoute === 'user' ? 'users' : shownRoute))?.key ?? 'dashboard';
  const username = admin ? (pick(admin, 'username', 'name') ?? '') : '';
  const sidebar = <div className="flex flex-col h-full storm-lines">
    <div className="flex items-center gap-3 px-[18px] pt-[18px] pb-4">
      <Logo size={44} />
      <div className="min-w-0">
        <p className="font-black text-[18px] leading-tight tracking-tight">{t('app')}<span className="text-primary">.</span></p>
        <p className="text-xs text-muted truncate">{t('panel')}</p>
      </div>
      <button className="ms-auto lg:hidden grid place-items-center w-9 h-9 bolt-cut-sm border border-line text-muted hover:text-text transition"
        onClick={() => setMenuOpen(false)} aria-label="close">
        <svg viewBox="0 0 24 24" className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round"><path d="M6 6l12 12M18 6L6 18" /></svg>
      </button>
    </div>
    <div className="mx-[18px] h-px bg-gradient-to-l from-transparent via-primary/50 to-accent/40" aria-hidden="true" />
    <nav className="flex-1 px-2.5 pb-3 overflow-y-auto" aria-label={t('panel')}>
      {(['groupMain', 'groupNetwork', 'groupSystem'] as Key[]).map(g => {
        const items = nav.filter(n => n.group === g);
        if (!items.length) return null;
        return <div key={g} className="mb-1">
          <p className="px-3 pt-4 pb-1.5 text-[11px] font-black tracking-wide text-faint flex items-center gap-2">
            {t(g)}<span className="flex-1 h-px bg-lineSoft" aria-hidden="true" />
          </p>
          {items.map(n => {
            const active = activeNav === n.route;
            return <button key={n.route} onClick={() => go(n.route)} aria-current={active ? 'page' : undefined}
              className={`group relative w-full flex items-center gap-3 bolt-cut-sm px-2.5 py-[7px] min-h-[46px] text-sm transition text-start ${
                active ? 'bg-gradient-to-l from-primary/18 via-primary/8 to-transparent text-text font-extrabold'
                       : 'text-muted font-medium hover:bg-panel2/80 hover:text-text'}`}>
              {active && <span className="absolute inset-y-[9px] start-0 w-[3px] bg-bolt shadow-glow" aria-hidden="true" />}
              <NavIcon route={n.route} active={active} />
              <span className="truncate">{t(n.key)}</span>
              {active && <span className="ms-auto w-1.5 h-1.5 rounded-full bg-primary shrink-0" aria-hidden="true" />}
            </button>;
          })}
        </div>;
      })}
    </nav>
    <div className="px-3.5 py-3.5 border-t border-lineSoft space-y-2.5 bg-ink/40">
      {admin && <div className="flex items-center gap-2.5 px-1.5 min-w-0">
        <span className="grid place-items-center w-9 h-9 shrink-0 bolt-cut-sm bg-icefront text-ink font-black text-sm" aria-hidden="true">
          {String(username || '?').trim().charAt(0).toUpperCase()}
        </span>
        <span className="min-w-0">
          <span className="block text-[13px] font-bold truncate" dir="auto">{username}</span>
          <span className="flex items-center gap-1.5 text-[11px] text-muted">
            <span className="w-1.5 h-1.5 rounded-full bg-success animate-liveDot" aria-hidden="true" />
            {t(('role' + role[0].toUpperCase() + role.slice(1)) as Key)}
          </span>
        </span>
      </div>}
      <div className="flex gap-2">
        <button className="flex-1 inline-flex items-center justify-center gap-1.5 border border-line rounded-xl py-2 text-xs font-semibold hover:border-accent/60 hover:text-accentText transition"
          onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>
          <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><circle cx="12" cy="12" r="8.5" /><path d="M3.5 12h17M12 3.5c2.4 2.3 3.6 5.2 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.2-3.6-8.5s1.2-6.2 3.6-8.5z" /></svg>
          {lang === 'fa' ? 'English' : 'فارسی'}</button>
        <button className="flex-1 inline-flex items-center justify-center gap-1.5 border border-line rounded-xl py-2 text-xs font-semibold hover:border-red-400/60 hover:text-red-300 transition" onClick={logout}>
          <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M14 4h4a2 2 0 012 2v12a2 2 0 01-2 2h-4M10.5 16.5L15 12l-4.5-4.5M15 12H3.5" /></svg>
          {t('logout')}</button>
      </div>
    </div>
  </div>;

  return <div className="min-h-screen bg-ink">
    <aside className="hidden lg:block fixed inset-y-0 start-0 w-[248px] bg-sidebar/95 border-e border-lineSoft z-30">{sidebar}</aside>
    {menuOpen && <div className="lg:hidden fixed inset-0 z-40">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm animate-overlayIn" onClick={() => setMenuOpen(false)} />
      <aside className="drawer-panel absolute inset-y-0 start-0 w-[264px] max-w-[86vw] bg-sidebar border-e border-line shadow-pop">{sidebar}</aside>
    </div>}
    <div className="lg:ps-[248px]">
      <header className="sticky top-0 z-20 bg-ink/85 backdrop-blur-md border-b border-lineSoft px-4 sm:px-6 py-3 flex items-center gap-3">
        <button className="lg:hidden grid place-items-center w-10 h-10 bolt-cut-sm border border-line text-muted hover:text-primaryText hover:border-primary/50 transition"
          onClick={() => setMenuOpen(true)} aria-label="menu" aria-expanded={menuOpen}>
          <svg viewBox="0 0 24 24" className="w-5 h-5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M4 7h16M4 12h10M4 17h16" /></svg>
        </button>
        <span className="hidden sm:grid place-items-center w-9 h-9 bolt-cut-sm bg-primary/12 border border-primary/30 text-primaryText" aria-hidden="true">
          <svg viewBox="0 0 24 24" className="w-[18px] h-[18px]"><path d="M13.5 2L5 13.5h5L8.5 22 19 10h-5.5z" fill="currentColor" /></svg>
        </span>
        <div className="min-w-0">
          <h1 className="text-[19px] font-black leading-tight truncate">{shownRoute === 'user' ? t('detail') : t(title)}</h1>
          <p className="hidden sm:block text-[11px] text-faint leading-tight">{t('app')} · {t('panel')}</p>
        </div>
        <div className="ms-auto flex items-center gap-2">
          {admin && <span className="hidden md:inline-flex items-center gap-2 text-xs text-muted border border-lineSoft bg-panel2/60 bolt-cut-sm px-3 py-2">
            <span className="w-1.5 h-1.5 rounded-full bg-success animate-liveDot" aria-hidden="true" />
            <span dir="auto" className="font-semibold text-text/85">{username}</span>
            <span className="text-faint">·</span>{t(('role' + role[0].toUpperCase() + role.slice(1)) as Key)}
          </span>}
          <button className="lg:hidden border border-line rounded-xl px-3 py-2 text-xs font-bold hover:border-accent/60 hover:text-accentText transition"
            onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>{lang === 'fa' ? 'EN' : 'فا'}</button>
        </div>
      </header>
      <main className="p-4 sm:p-6 max-w-[1380px] mx-auto">
        {shownRoute === 'dashboard' && <Dashboard />}
        {shownRoute === 'users' && <Users openUser={(id) => go('user', id)} role={role} />}
        {shownRoute === 'user' && userId && <UserDetail id={userId} back={() => go('users')} role={role} />}
        {shownRoute === 'connections' && <Connections role={role} />}
        {shownRoute === 'operators' && <Operators />}
        {shownRoute === 'protocols' && <Protocols />}
        {shownRoute === 'inbounds' && <Inbounds />}
        {shownRoute === 'subscriptions' && <Subscriptions />}
        {shownRoute === 'sudoku' && <Sudoku />}
        {shownRoute === 'sponsor' && <Sponsor />}
        {shownRoute === 'server' && <Server />}
        {shownRoute === 'speedtest' && <SpeedTest />}
        {shownRoute === 'update' && <Update />}
        {shownRoute === 'backup' && <Backup />}
        {shownRoute === 'audit' && <Audit />}
        {shownRoute === 'settings' && <Settings />}
      </main>
      <footer className="px-4 sm:px-6 pb-6 text-center text-xs text-faint">
        <span className="inline-flex items-center gap-2">
          <span className="h-px w-8 bg-gradient-to-l from-transparent to-primary/50" aria-hidden="true" />
          آذرخش · <span dir="ltr" className="tracking-wide">AZARAKHSH Panel</span>
          <span className="h-px w-8 bg-gradient-to-r from-transparent to-accent/50" aria-hidden="true" />
        </span>
      </footer>
    </div>
  </div>;
}
