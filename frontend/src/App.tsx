import { useCallback, useEffect, useState } from 'react';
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

type Route = 'dashboard' | 'users' | 'user' | 'connections' | 'protocols' | 'inbounds' | 'subscriptions' | 'server' | 'speedtest' | 'update' | 'backup' | 'settings' | 'audit' | 'operators';
export type Role = 'owner' | 'admin' | 'operator' | 'viewer';
const FULL: Role[] = ['owner', 'admin'];
const NAV: { route: Route; key: Key; icon: string; roles: Role[]; group: Key }[] = [
  { route: 'dashboard', group: 'groupMain', key: 'dashboard', icon: '◧', roles: ['owner', 'admin', 'operator', 'viewer'] },
  { route: 'users', group: 'groupMain', key: 'users', icon: '◉', roles: ['owner', 'admin', 'operator', 'viewer'] },
  { route: 'connections', group: 'groupMain', key: 'connections', icon: '⇄', roles: ['owner', 'admin', 'operator'] },
  { route: 'operators', group: 'groupMain', key: 'operators', icon: '♟', roles: ['owner'] },
  { route: 'protocols', group: 'groupNetwork', key: 'protocols', icon: '⬡', roles: FULL },
  { route: 'inbounds', group: 'groupNetwork', key: 'inbounds', icon: '⇥', roles: FULL },
  { route: 'subscriptions', group: 'groupNetwork', key: 'subscriptions', icon: '↗', roles: ['owner', 'admin', 'operator'] },
  { route: 'server', group: 'groupSystem', key: 'server', icon: '▦', roles: ['owner', 'admin', 'viewer'] },
  { route: 'speedtest', group: 'groupSystem', key: 'speedtest', icon: '⚡', roles: FULL },
  { route: 'update', group: 'groupSystem', key: 'update', icon: '⬆', roles: ['owner'] },
  { route: 'backup', group: 'groupSystem', key: 'backup', icon: '⧉', roles: FULL },
  { route: 'audit', group: 'groupSystem', key: 'audit', icon: '☰', roles: FULL },
  { route: 'settings', group: 'groupSystem', key: 'settings', icon: '⚙', roles: FULL },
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
  const go = (r: Route, arg?: string | number) => {
    location.hash = r === 'user' ? `/users/${encodeURIComponent(String(arg))}` : `/${r}`;
  };
  const logout = async () => {
    try { await api.post('/auth/logout'); } catch { /* session may already be gone */ }
    setAdmin(null); setAuth('anon');
  };

  if (auth === 'loading') return <div className="min-h-screen grid place-items-center"><Spinner /></div>;
  if (auth === 'anon') return <Login setupNeeded={setupNeeded}
    onDone={(a) => { setAdmin(a); setSetupNeeded(false); setAuth('in'); }} />;

  const role: Role = (['owner', 'admin', 'operator', 'viewer'].includes(admin?.role) ? admin.role : 'owner') as Role;
  const nav = NAV.filter(n => n.roles.includes(role));
  const activeNav = route === 'user' ? 'users' : route;
  const allowed = route === 'user' || nav.some(n => n.route === route);
  const shownRoute: Route = allowed ? route : 'dashboard';
  const title = NAV.find(n => n.route === (shownRoute === 'user' ? 'users' : shownRoute))?.key ?? 'dashboard';
  const sidebar = <div className="flex flex-col h-full">
    <div className="flex items-center gap-3 px-[18px] pt-[18px] pb-3">
      <Logo size={40} />
      <div className="min-w-0">
        <p className="font-extrabold text-[17px] leading-tight">{t('app')}</p>
        <p className="text-xs text-muted truncate">{t('panel')}</p>
      </div>
    </div>
    <nav className="flex-1 px-2.5 pb-3 overflow-y-auto">
      {(['groupMain', 'groupNetwork', 'groupSystem'] as Key[]).map(g => {
        const items = nav.filter(n => n.group === g);
        if (!items.length) return null;
        return <div key={g} className="mb-1">
          <p className="px-3 pt-4 pb-1.5 text-[11px] font-bold text-faint">{t(g)}</p>
          {items.map(n =>
            <button key={n.route} onClick={() => go(n.route)}
              className={`w-full flex items-center gap-3 rounded-xl px-3 py-2 min-h-[40px] text-sm transition text-start ${
                activeNav === n.route ? 'bg-primary/15 text-primaryText font-bold' : 'text-muted font-medium hover:bg-panel2 hover:text-text'}`}>
              <span className="w-5 text-center shrink-0">{n.icon}</span>{t(n.key)}
            </button>)}
        </div>;
      })}
    </nav>
    <div className="px-3.5 py-3 border-t border-lineSoft space-y-2">
      {admin && <p className="text-xs text-muted px-2 truncate" dir="auto">
        {pick(admin, 'username', 'name') ?? ''} · {t(('role' + role[0].toUpperCase() + role.slice(1)) as Key)}</p>}
      <div className="flex gap-2">
        <button className="flex-1 border border-line rounded-xl py-2 text-xs hover:text-primaryText transition"
          onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>{lang === 'fa' ? 'English' : 'فارسی'}</button>
        <button className="flex-1 border border-line rounded-xl py-2 text-xs hover:text-red-300 transition" onClick={logout}>{t('logout')}</button>
      </div>
    </div>
  </div>;

  return <div className="min-h-screen bg-ink">
    <aside className="hidden lg:block fixed inset-y-0 start-0 w-[242px] bg-sidebar border-e border-line z-30">{sidebar}</aside>
    {menuOpen && <div className="lg:hidden fixed inset-0 z-40">
      <div className="absolute inset-0 bg-black/70" onClick={() => setMenuOpen(false)} />
      <aside className="absolute inset-y-0 start-0 w-[242px] max-w-[85vw] bg-sidebar border-e border-line animate-fadeUp">{sidebar}</aside>
    </div>}
    <div className="lg:ps-[242px]">
      <header className="sticky top-0 z-20 bg-ink/90 backdrop-blur border-b border-lineSoft px-4 sm:px-6 py-3 flex items-center gap-3">
        <button className="lg:hidden border border-line rounded-xl w-10 h-10 grid place-items-center" onClick={() => setMenuOpen(true)} aria-label="menu">☰</button>
        <h1 className="text-[19px] font-extrabold">{shownRoute === 'user' ? t('detail') : t(title)}</h1>
        <button className="ms-auto lg:hidden border border-line rounded-xl px-3 py-2 text-xs"
          onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>{lang === 'fa' ? 'EN' : 'فا'}</button>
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
        {shownRoute === 'server' && <Server />}
        {shownRoute === 'speedtest' && <SpeedTest />}
        {shownRoute === 'update' && <Update />}
        {shownRoute === 'backup' && <Backup />}
        {shownRoute === 'audit' && <Audit />}
        {shownRoute === 'settings' && <Settings />}
      </main>
      <footer className="px-4 sm:px-6 pb-6 text-center text-xs text-muted">آذرخش · <span dir="ltr">AZARAKHSH Panel</span></footer>
    </div>
  </div>;
}
