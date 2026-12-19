import { useState } from 'react';
import { api, unwrap, pick } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { btnPrimary, errMsg, input, label } from '../lib/ui';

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
  return <div className="min-h-screen flex items-center justify-center p-4 bg-[radial-gradient(600px_300px_at_50%_-50px,rgba(43,255,136,.12),transparent)]">
    <form onSubmit={submit} className="w-full max-w-sm bg-panel border border-line rounded-3xl p-6 sm:p-8 shadow-glow animate-fadeUp">
      <div className="flex items-start justify-between">
        <div>
          <div className="w-11 h-11 rounded-2xl bg-neon text-black grid place-items-center font-black text-xl mb-3">V</div>
          <h1 className="text-2xl font-black">{t('app')}</h1>
          <p className="text-muted text-sm mt-1">{setupNeeded ? t('setupHint') : t('panel')}</p>
        </div>
        <button type="button" className="text-xs border border-line rounded-lg px-2 py-1 text-muted hover:text-neon"
          onClick={() => setLang(lang === 'fa' ? 'en' : 'fa')}>{lang === 'fa' ? 'EN' : 'فا'}</button>
      </div>
      <h2 className="font-bold mt-6 mb-4">{setupNeeded ? t('setup') : t('login')}</h2>
      <label className={label}>{t('username')}</label>
      <input className={input} value={username} onChange={e => setUsername(e.target.value)} required autoComplete="username" dir="ltr" />
      <label className={`${label} mt-4`}>{t('password')}</label>
      <input className={input} type="password" value={password} onChange={e => setPassword(e.target.value)} required
        autoComplete={setupNeeded ? 'new-password' : 'current-password'} dir="ltr" />
      {setupNeeded && <>
        <label className={`${label} mt-4`}>{t('confirmPassword')}</label>
        <input className={input} type="password" value={confirm} onChange={e => setConfirm(e.target.value)} required autoComplete="new-password" dir="ltr" />
      </>}
      {error && <p className="mt-4 text-sm text-red-300 bg-red-500/10 border border-red-500/40 rounded-xl px-3 py-2">{error}</p>}
      <button className={`${btnPrimary} w-full mt-6 !py-3`} disabled={busy}>{busy ? '…' : setupNeeded ? t('createAdmin') : t('signIn')}</button>
    </form>
  </div>;
}
