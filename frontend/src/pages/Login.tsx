import { useState } from 'react';
import { api, unwrap, pick } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { btnPrimary, errMsg, input, label } from '../lib/ui';
import Logo from '../lib/Logo';

// AZARAKHSH storm scene, CSS-only: obsidian night sky, ice-blue storm
// front, animated rain, a flickering amber bolt over a dark ridge.
// No images, no dependencies; motion stops under prefers-reduced-motion
// (global rule) and the scene is aria-hidden decoration only.
const stormCss = `
.az-sky{background:
  radial-gradient(720px 380px at 78% -6%,rgba(56,189,248,.20),transparent 62%),
  radial-gradient(640px 420px at 12% 108%,rgba(255,178,36,.14),transparent 60%),
  linear-gradient(180deg,#0A1120 0%,#05070C 52%,#030408 100%)}
.az-stars{background-image:
  radial-gradient(1.5px 1.5px at 12% 18%,rgba(186,230,253,.9),transparent 60%),
  radial-gradient(1px 1px at 28% 9%,rgba(244,247,252,.8),transparent 60%),
  radial-gradient(1.5px 1.5px at 44% 22%,rgba(186,230,253,.7),transparent 60%),
  radial-gradient(1px 1px at 63% 12%,rgba(244,247,252,.9),transparent 60%),
  radial-gradient(1.5px 1.5px at 81% 26%,rgba(186,230,253,.8),transparent 60%),
  radial-gradient(1px 1px at 92% 14%,rgba(255,207,107,.9),transparent 60%),
  radial-gradient(1px 1px at 6% 38%,rgba(186,230,253,.6),transparent 60%),
  radial-gradient(1.5px 1.5px at 70% 40%,rgba(244,247,252,.55),transparent 60%)}
.az-cloud{background:radial-gradient(closest-side,rgba(18,24,38,.95),rgba(18,24,38,0) 72%);
  filter:blur(6px);animation:az-drift 26s ease-in-out infinite alternate}
.az-rain{background-image:repeating-linear-gradient(102deg,transparent 0 46px,rgba(125,211,252,.16) 46px 47px,transparent 47px 92px);
  background-size:180px 320px;animation:az-rain .55s linear infinite;opacity:.55}
.az-rain-far{background-image:repeating-linear-gradient(102deg,transparent 0 70px,rgba(125,211,252,.09) 70px 71px,transparent 71px 140px);
  background-size:240px 420px;animation:az-rain .9s linear infinite;opacity:.5}
@keyframes az-rain{from{background-position:0 -320px}to{background-position:-68px 0}}
@keyframes az-drift{from{transform:translateX(-3%)}to{transform:translateX(3%)}}
.az-bolt{filter:drop-shadow(0 0 18px rgba(255,178,36,.75)) drop-shadow(0 0 64px rgba(255,140,0,.4));
  animation:az-flicker 7s linear infinite;transform-origin:50% 0}
.az-bolt-echo{filter:blur(14px);opacity:.5;animation:az-flicker 7s linear infinite}
@keyframes az-flicker{0%,100%{opacity:.92}3%{opacity:.25}5%{opacity:1}7%{opacity:.4}9%{opacity:.95}
  42%{opacity:.85}44%{opacity:.3}46%{opacity:1}48%{opacity:.55}50%{opacity:.92}}
.az-flash{background:radial-gradient(560px 340px at 50% 6%,rgba(186,230,253,.20),transparent 65%);
  animation:az-flicker 7s linear infinite}
.az-ridge{background:linear-gradient(180deg,#0C101B,#030408);
  clip-path:polygon(0 62%,14% 40%,27% 56%,41% 30%,55% 52%,68% 34%,82% 54%,100% 38%,100% 100%,0 100%)}
.az-ridge-near{background:linear-gradient(180deg,#070A12,#010204);
  clip-path:polygon(0 78%,18% 58%,34% 74%,52% 52%,70% 72%,86% 56%,100% 70%,100% 100%,0 100%)}
.az-horizon{background:linear-gradient(90deg,transparent,rgba(255,178,36,.5),rgba(56,189,248,.45),transparent);
  filter:blur(1px)}
`;

export default function Login({ setupNeeded, onDone }: { setupNeeded: boolean; onDone: (admin: any) => void }) {
  const { t, lang, setLang } = useI18n();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setError('');
    if (setupNeeded && password !== confirm) { setError(t('passwordMismatch')); return; }
    setBusy(true);
    try {
      const res = unwrap(await api.post(setupNeeded ? '/auth/setup' : '/auth/login', { username, password }));
      onDone(pick(res, 'admin', 'user') ?? { username });
    } catch (err) { setError(errMsg(err)); }
    finally { setBusy(false); }
  };
  const field = `${input} bolt-cut-sm bg-ink/70 !py-3 hover:border-accent/50 focus:!border-accent`;
  return <div className="az-sky relative min-h-dvh flex items-center justify-center p-4 py-10 bg-ink overflow-hidden">
    <style>{stormCss}</style>
    {/* Storm scene (decoration only) */}
    <div aria-hidden className="pointer-events-none absolute inset-0">
      <div className="az-stars absolute inset-0" />
      <div className="az-flash absolute inset-0" />
      <div className="az-cloud absolute -top-24 -start-32 w-[34rem] h-72 rounded-full" />
      <div className="az-cloud absolute -top-32 end-[-8rem] w-[40rem] h-80 rounded-full" style={{ animationDelay: '-12s' }} />
      <svg className="az-bolt-echo absolute top-[4%] start-1/2 -translate-x-1/2 rtl:translate-x-1/2 h-[46vh] max-h-[26rem]" viewBox="0 0 64 64" fill="#FFB224">
        <path d="M38 2L15 39h12l-4 23 26-37H36z" />
      </svg>
      <svg className="az-bolt absolute top-[4%] start-1/2 -translate-x-1/2 rtl:translate-x-1/2 h-[46vh] max-h-[26rem]" viewBox="0 0 64 64">
        <defs><linearGradient id="az-login-bolt" x1="0" y1="0" x2=".6" y2="1">
          <stop offset="0" stopColor="#FFE9B0" /><stop offset=".5" stopColor="#FFB224" />
          <stop offset="1" stopColor="#FF8A1E" /></linearGradient></defs>
        <path d="M38 2L15 39h12l-4 23 26-37H36z" fill="url(#az-login-bolt)" />
      </svg>
      <div className="az-rain-far absolute inset-0" />
      <div className="az-ridge absolute inset-x-0 bottom-0 h-[34vh]" />
      <div className="az-horizon absolute inset-x-0 bottom-[21vh] h-px" />
      <div className="az-ridge-near absolute inset-x-0 bottom-0 h-[26vh]" />
      <div className="az-rain absolute inset-0" />
      <div className="absolute inset-0 bg-gradient-to-t from-ink/70 via-transparent to-transparent" />
    </div>
    {/* Bolt-cut glass card: gradient edge wrapper + obsidian inner */}
    <div className="relative z-10 w-full max-w-sm bolt-cut-lg bg-gradient-to-b from-primary/60 via-line to-accent/50 p-px shadow-pop animate-fadeUp">
      <form onSubmit={submit} className="bolt-cut-lg bg-panel/90 backdrop-blur-xl storm-lines p-6 sm:p-8">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="mb-3 drop-shadow-[0_0_16px_rgba(255,178,36,.45)]"><Logo size={56} /></div>
            <p dir="ltr" className="text-[11px] font-bold tracking-[.38em] text-accentText text-start">AZARAKHSH</p>
            <h1 className="text-3xl font-extrabold tracking-tight mt-1">{t('app')}</h1>
            <p className="text-muted text-sm mt-1">{setupNeeded ? t('setupHint') : t('panel')}</p>
          </div>
          <button type="button" className="shrink-0 text-xs font-bold border border-line bolt-cut-sm px-2.5 py-1.5 text-muted bg-ink/60 hover:text-primaryText hover:border-primary/50 transition"
            onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>{lang === 'fa' ? 'EN' : 'فا'}</button>
        </div>
        <h2 className="flex items-center gap-2.5 font-extrabold mt-7 mb-4 before:h-5 before:w-[3px] before:shrink-0 before:bg-gradient-to-b before:from-primary before:to-accent before:[clip-path:polygon(0_0,100%_0,100%_65%,0_100%)] before:content-['']">
          {setupNeeded ? t('setup') : t('login')}</h2>
        <label className={label}>{t('username')}</label>
        <input className={field} value={username} onChange={e => setUsername(e.target.value)} required autoComplete="username" dir="ltr" />
        <label className={`${label} mt-4`}>{t('password')}</label>
        <input className={field} type="password" value={password} onChange={e => setPassword(e.target.value)} required
          autoComplete={setupNeeded ? 'new-password' : 'current-password'} dir="ltr" />
        {setupNeeded && <>
          <label className={`${label} mt-4`}>{t('confirmPassword')}</label>
          <input className={field} type="password" value={confirm} onChange={e => setConfirm(e.target.value)} required autoComplete="new-password" dir="ltr" />
        </>}
        {error && <p className="mt-4 text-sm text-red-300 bg-red-500/10 border border-red-500/40 bolt-cut-sm px-3 py-2" dir="auto">{error}</p>}
        <button className={`${btnPrimary} bolt-cut-sm bg-bolt shadow-glow hover:brightness-110 active:scale-[.98] w-full mt-6 !py-3.5 text-base`} disabled={busy}>
          {busy ? '…' : '⚡ ' + (setupNeeded ? t('createAdmin') : t('signIn'))}</button>
      </form>
    </div>
  </div>;
}
