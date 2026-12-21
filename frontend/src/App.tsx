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

type Route = 'dashboard' | 'users' | 'user' | 'connections' | 'protocols' | 'inbounds' | 'subscriptions' | 'server' | 'speedtest' | 'backup' | 'settings' | 'audit' | 'operators';
export type Role = 'owner' | 'admin' | 'operator' | 'viewer';
const FULL: Role[] = ['owner', 'admin'];
const NAV: { route: Route; key: Key; icon: string; roles: Role[] }[] = [
  { route: 'dashboard', key: 'dashboard', icon: '◧', roles: ['owner', 'admin', 'operator', 'viewer'] },
  { route: 'users', key: 'users', icon: '◉', roles: ['owner', 'admin', 'operator', 'viewer'] },
  { route: 'connections', key: 'connections', icon: '⇄', roles: ['owner', 'admin', 'operator'] },
  { route: 'operators', key: 'operators', icon: '♟', roles: ['owner'] },
  { route: 'protocols', key: 'protocols', icon: '⬡', roles: FULL },
  { route: 'inbounds', key: 'inbounds', icon: '⇥', roles: FULL },
  { route: 'subscriptions', key: 'subscriptions', icon: '↗', roles: ['owner', 'admin', 'operator'] },
  { route: 'server', key: 'server', icon: '▦', roles: ['owner', 'admin', 'viewer'] },
  { route: 'speedtest', key: 'speedtest', icon: '⚡', roles: FULL },
  { route: 'backup', key: 'backup', icon: '⧉', roles: FULL },
  { route: 'audit', key: 'audit', icon: '☰', roles: FULL },
  { route: 'settings', key: 'settings', icon: '⚙', roles: FULL },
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
    <div className="flex items-center gap-3 px-5 py-5">
      <Logo size={42} />
      <div className="min-w-0">
        <p className="font-black leading-tight">{t('app')}</p>
        <p className="text-[11px] text-muted truncate">{t('panel')}</p>
      </div>
    </div>
    <nav className="flex-1 px-3 space-y-1 overflow-y-auto">
      {nav.map(n =>
        <button key={n.route} onClick={() => go(n.route)}
          className={`w-full flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm transition text-start ${
            activeNav === n.route ? 'bg-neon/12 text-neon border border-neon/30 font-bold' : 'text-slate-300 hover:bg-panel2 border border-transparent'}`}>
          <span className="w-5 text-center shrink-0">{n.icon}</span>{t(n.key)}
        </button>)}
    </nav>
    <div className="p-3 border-t border-line space-y-2">
      {admin && <p className="text-xs text-muted px-2 truncate" dir="auto">
        {pick(admin, 'username', 'name') ?? ''} · {t(('role' + role[0].toUpperCase() + role.slice(1)) as Key)}</p>}
      <div className="flex gap-2">
        <button className="flex-1 border border-line rounded-xl py-2 text-xs hover:text-neon transition"
          onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>{lang === 'fa' ? 'English' : 'فارسی'}</button>
        <button className="flex-1 border border-line rounded-xl py-2 text-xs hover:text-red-300 transition" onClick={logout}>{t('logout')}</button>
      </div>
    </div>
  </div>;

  return <div className="min-h-screen bg-ink">
    <aside className="hidden lg:block fixed inset-y-0 start-0 w-64 bg-panel border-e border-line z-30">{sidebar}</aside>
    {menuOpen && <div className="lg:hidden fixed inset-0 z-40">
      <div className="absolute inset-0 bg-black/70" onClick={() => setMenuOpen(false)} />
      <aside className="absolute inset-y-0 start-0 w-72 max-w-[85vw] bg-panel border-e border-line animate-fadeUp">{sidebar}</aside>
    </div>}
    <div className="lg:ps-64">
      <header className="sticky top-0 z-20 bg-ink/90 backdrop-blur border-b border-line px-4 sm:px-6 py-3.5 flex items-center gap-3">
        <button className="lg:hidden border border-line rounded-xl w-10 h-10 grid place-items-center" onClick={() => setMenuOpen(true)} aria-label="menu">☰</button>
        <h1 className="text-lg sm:text-xl font-black">{shownRoute === 'user' ? t('detail') : t(title)}</h1>
        <button className="ms-auto lg:hidden border border-line rounded-xl px-3 py-2 text-xs"
          onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>{lang === 'fa' ? 'EN' : 'فا'}</button>
      </header>
      <main className="p-4 sm:p-6 max-w-[1400px] mx-auto">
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
        {shownRoute === 'backup' && <Backup />}
        {shownRoute === 'audit' && <Audit />}
        {shownRoute === 'settings' && <Settings />}
      </main>
    </div>
  </div>;
}
