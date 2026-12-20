// REST client: base /api, cookie auth (credentials: include), CSRF header.
// CSRF token is captured from /api/auth/me, /api/auth/login, /api/auth/setup
// responses (csrf_token / csrfToken) and/or a readable `csrf_token` cookie,
// then sent as X-CSRF-Token on mutations. 401 -> onUnauthorized callback.
let csrf = '';
let onUnauthorized: (() => void) | null = null;
export function setOnUnauthorized(fn: (() => void) | null) { onUnauthorized = fn; }
export function setCsrf(v?: string | null) { if (v) csrf = v; }
function csrfFromCookie(): string {
  const m = document.cookie.match(/(?:^|;\s*)(?:csrf_token|X-CSRF-Token)=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}
export class ApiError extends Error {
  status: number; body: any;
  constructor(status: number, body: any) {
    super(body?.error || body?.message || `HTTP ${status}`);
    this.status = status; this.body = body;
  }
}
function captureCsrf(data: any) {
  const v = data?.csrf_token || data?.csrfToken || data?.csrf || data?.data?.csrf_token || data?.data?.csrfToken;
  if (typeof v === 'string') csrf = v;
}
async function request<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') {
    const token = csrf || csrfFromCookie();
    if (token) headers['X-CSRF-Token'] = token;
  }
  const res = await fetch(`/api${path}`, {
    method, headers, credentials: 'include',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data: any = null;
  if (text) { try { data = JSON.parse(text); } catch { data = text; } }
  captureCsrf(data);
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth/')) onUnauthorized?.();
    throw new ApiError(res.status, data);
  }
  return data as T;
}
export const api = {
  get: <T = any>(p: string) => request<T>('GET', p),
  post: <T = any>(p: string, b?: unknown) => request<T>('POST', p, b ?? {}),
  put: <T = any>(p: string, b?: unknown) => request<T>('PUT', p, b ?? {}),
  patch: <T = any>(p: string, b?: unknown) => request<T>('PATCH', p, b ?? {}),
  del: <T = any>(p: string) => request<T>('DELETE', p),
};
// ---- response normalisation helpers (tolerant to envelope variants) ----
export function unwrap<T = any>(data: any): T {
  if (data && typeof data === 'object' && 'data' in data && data.data !== undefined &&
      !('items' in data) && !('total' in data)) return data.data;
  return data;
}
export function listOf(data: any): any[] {
  const d = unwrap(data);
  if (Array.isArray(d)) return d;
  for (const k of ['items', 'users', 'subscriptions', 'protocols', 'backups', 'events', 'audit', 'logs', 'results', 'records'])
    if (Array.isArray(d?.[k])) return d[k];
  return [];
}
export function pick(obj: any, ...keys: string[]): any {
  for (const k of keys) if (obj?.[k] !== undefined && obj?.[k] !== null) return obj[k];
  return undefined;
}
export function num(v: any): number | null {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v); return Number.isFinite(n) ? n : null;
}
export const GB = 1024 ** 3;
export function fmtBytes(v: any, locale = 'en-US'): string {
  const n = num(v); if (n === null) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0, x = n;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  return `${x.toLocaleString(locale, { maximumFractionDigits: x >= 100 ? 0 : 2 })} ${units[i]}`;
}
export function fmtDate(v: any, locale: string): string {
  if (!v) return '—';
  const d = typeof v === 'number' ? new Date(v < 1e12 ? v * 1000 : v) : new Date(v);
  return isNaN(d.getTime()) ? String(v) : d.toLocaleString(locale);
}
export function fmtUptime(v: any): string {
  const s = num(v); if (s === null) return v ? String(v) : '—';
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return `${d}d ${h}h ${m}m`;
}

/** Absolute URL for a panel-relative path (e.g. /sub/<token>). */
export function absUrl(path: string): string {
  if (/^https?:\/\//.test(path)) return path;
  return `${window.location.origin}${path.startsWith('/') ? '' : '/'}${path}`;
}

export function fmtRate(v: any, locale = 'en-US'): string {
  const n = num(v); if (n === null) return '—';
  return `${fmtBytes(n, locale)}/s`;
}
