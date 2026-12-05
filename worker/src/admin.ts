// Built-in self-hosted Settings & Status Panel (/admin) backed by the Hub Durable Object.
// Disabled (404) unless ADMIN_TOKEN / RUNNER_TOKEN or GitHub OAuth (GITHUB_OAUTH_CLIENT_ID +
// GITHUB_OAUTH_CLIENT_SECRET + ADMIN_USERS) is configured (and ADMIN_ENABLED !== 'off').
// Root Worker secrets stay strictly in Cloudflare Secrets; AI provider keys saved via /admin
// are write-only and encrypted at rest (AES-256-GCM) in Durable Object SQLite.
import {
  hmacHex,
  parseAdminUserLogins,
  safeEqual,
  type EffectiveAdminSettings,
  type RuntimeSettingsOverrides,
  type WorkerEnvVars,
} from './util.ts';
import { aiSecretStatus, type AiSecretStatusItem } from './secrets.ts';
import { escapeHtml } from './setup.ts';

const SESSION_COOKIE = 'litecr_admin_session';
const OAUTH_STATE_COOKIE = 'litecr_admin_oauth_state';
const SESSION_TTL_SEC = 12 * 3600;
const OAUTH_STATE_TTL_SEC = 600;
const COOKIE_RE = /^(\d{1,12})\.([0-9a-f]{32})\.([0-9a-f]{64})$/;
const OAUTH_COOKIE_RE = /^(\d{1,12})\.([0-9a-f]{32})\.gh\.([a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)\.([0-9a-f]{64})$/;
const GITHUB_LOGIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const OAUTH_CODE_RE = /^[A-Za-z0-9_-]{1,200}$/;
const GITHUB_WEB_ORIGIN = 'https://github.com';
const enc = new TextEncoder();

export interface SecretStatusItem {
  name: string;
  group: 'github' | 'auth';
  configured: boolean;
  note: string;
}

export interface AdminConfigSnapshot {
  effective: EffectiveAdminSettings;
  envDefaults: EffectiveAdminSettings;
  overrides: RuntimeSettingsOverrides;
  readonly: {
    botSlug: string;
    appId: string;
    githubApi: string;
    oauthClientId?: string;
  };
}

export interface AdminHubState {
  status: {
    counts: Record<string, number>;
    runners: Array<{
      id: string;
      name: string;
      capacity: number;
      since: number;
      group?: string;
      draining?: boolean;
    }>;
    booting: Array<{
      id: string;
      provider: string;
      started_at: number;
    }>;
    recent: Array<{
      id: number;
      repo: string;
      pr: number;
      head_sha: string | null;
      trigger: string;
      state: string;
      provider: string | null;
      attempts: number;
      detail: string | null;
      updated_at: number;
    }>;
  };
  config: AdminConfigSnapshot;
  aiSecrets?: AiSecretStatusItem[];
}

export function adminSecret(env: WorkerEnvVars): string {
  return (env.ADMIN_TOKEN || '').trim() || (env.RUNNER_TOKEN || '').trim();
}

export function adminAuthSource(env: WorkerEnvVars): 'ADMIN_TOKEN' | 'RUNNER_TOKEN' | 'none' {
  if ((env.ADMIN_TOKEN || '').trim()) return 'ADMIN_TOKEN';
  if ((env.RUNNER_TOKEN || '').trim()) return 'RUNNER_TOKEN';
  return 'none';
}

export function adminGitHubUsers(env: WorkerEnvVars): string[] {
  return parseAdminUserLogins(env.ADMIN_USERS);
}

function hasOAuthClient(env: WorkerEnvVars): boolean {
  return Boolean((env.GITHUB_OAUTH_CLIENT_ID || '').trim() && (env.GITHUB_OAUTH_CLIENT_SECRET || '').trim());
}

export function isGitHubOAuthEnabled(env: WorkerEnvVars, effectiveAdminUsers?: readonly string[]): boolean {
  const users = effectiveAdminUsers ?? adminGitHubUsers(env);
  return hasOAuthClient(env) && users.length > 0;
}

function isGitHubOAuthPartial(env: WorkerEnvVars, oauthEnabled: boolean): boolean {
  if (oauthEnabled) return false;
  return Boolean(
    (env.GITHUB_OAUTH_CLIENT_ID || '').trim() ||
    (env.GITHUB_OAUTH_CLIENT_SECRET || '').trim() ||
    (env.ADMIN_USERS || '').trim(),
  );
}

export function isAdminEnabled(env: WorkerEnvVars): boolean {
  if (String(env.ADMIN_ENABLED || '').trim().toLowerCase() === 'off') return false;
  return Boolean(adminSecret(env) || isGitHubOAuthEnabled(env));
}

export function canRouteAdmin(env: WorkerEnvVars): boolean {
  if (String(env.ADMIN_ENABLED || '').trim().toLowerCase() === 'off') return false;
  return Boolean(adminSecret(env) || hasOAuthClient(env));
}

export function secretStatus(env: WorkerEnvVars): SecretStatusItem[] {
  const has = (v?: string): boolean => Boolean((v || '').trim());
  return [
    { name: 'GITHUB_APP_PRIVATE_KEY', group: 'github', configured: has(env.GITHUB_APP_PRIVATE_KEY), note: 'GitHub App PEM key' },
    { name: 'GITHUB_WEBHOOK_SECRET', group: 'github', configured: has(env.GITHUB_WEBHOOK_SECRET), note: 'Webhook HMAC verification' },
    { name: 'RUNNER_TOKEN', group: 'auth', configured: has(env.RUNNER_TOKEN), note: 'Runner WS & API auth' },
    { name: 'ADMIN_TOKEN', group: 'auth', configured: has(env.ADMIN_TOKEN), note: 'Dedicated panel password (optional)' },
    { name: 'GITHUB_OAUTH_CLIENT_SECRET', group: 'auth', configured: has(env.GITHUB_OAUTH_CLIENT_SECRET), note: 'GitHub App Client Secret for /admin OAuth (optional)' },
  ];
}

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return [...buf].map(b => b.toString(16).padStart(2, '0')).join('');
}

function readCookie(req: Request, name: string): string {
  const raw = req.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return '';
}

function sessionCookieHeader(value: string, isHttps: boolean, maxAge: number): string {
  const attrs = [
    `${SESSION_COOKIE}=${value}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/admin',
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) attrs.push('Secure');
  return attrs.join('; ');
}

function oauthStateCookieHeader(value: string, isHttps: boolean, maxAge: number): string {
  const attrs = [
    `${OAUTH_STATE_COOKIE}=${value}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/admin/oauth',
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) attrs.push('Secure');
  return attrs.join('; ');
}

export async function createSessionCookieValue(
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ value: string; nonce: string; exp: number }> {
  const exp = nowSec + SESSION_TTL_SEC;
  const nonce = randomHex(16);
  const sig = await hmacHex(secret, enc.encode(`litecr-admin-v1:${exp}:${nonce}`));
  return { value: `${exp}.${nonce}.${sig}`, nonce, exp };
}

export async function verifySessionCookieValue(
  cookieVal: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ nonce: string; exp: number } | null> {
  const m = COOKIE_RE.exec(cookieVal);
  if (!m) return null;
  const exp = Number(m[1]);
  const nonce = m[2]!;
  const sig = m[3]!;
  if (!Number.isSafeInteger(exp) || exp <= nowSec) return null;
  const expected = await hmacHex(secret, enc.encode(`litecr-admin-v1:${exp}:${nonce}`));
  if (!safeEqual(sig, expected)) return null;
  return { nonce, exp };
}

export async function createOAuthSessionCookieValue(
  secret: string,
  login: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ value: string; nonce: string; exp: number; login: string }> {
  const norm = login.trim().toLowerCase();
  if (!GITHUB_LOGIN_RE.test(norm)) throw new Error(`Invalid GitHub login: "${login}"`);
  const exp = nowSec + SESSION_TTL_SEC;
  const nonce = randomHex(16);
  const sig = await hmacHex(secret, enc.encode(`litecr-admin-v2:${exp}:${nonce}:gh:${norm}`));
  return { value: `${exp}.${nonce}.gh.${norm}.${sig}`, nonce, exp, login: norm };
}

export async function verifyOAuthSessionCookieValue(
  cookieVal: string,
  secret: string,
  allowedUsers: readonly string[],
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ nonce: string; exp: number; login: string } | null> {
  const m = OAUTH_COOKIE_RE.exec(cookieVal);
  if (!m) return null;
  const exp = Number(m[1]);
  const nonce = m[2]!;
  const login = m[3]!;
  const sig = m[4]!;
  if (!Number.isSafeInteger(exp) || exp <= nowSec) return null;
  if (!allowedUsers.includes(login)) return null;
  const expected = await hmacHex(secret, enc.encode(`litecr-admin-v2:${exp}:${nonce}:gh:${login}`));
  if (!safeEqual(sig, expected)) return null;
  return { nonce, exp, login };
}

interface VerifiedAdminSession {
  auth: 'token' | 'github';
  label: string;
  login: string | null;
  nonce: string;
  exp: number;
  signingKey: string;
}

async function fetchEffectiveAdminUsers(env: WorkerEnvVars, hub: AdminHubStub): Promise<string[]> {
  if (!hasOAuthClient(env)) return adminGitHubUsers(env);
  try {
    const res = await hub.fetch('https://hub/admin/auth-config', { method: 'GET' });
    if (res.status === 404) return adminGitHubUsers(env);
    if (!res.ok) return [];
    const data = await res.json() as { hasOverride?: boolean; adminUsers?: unknown };
    if (!data.hasOverride) return adminGitHubUsers(env);
    if (!Array.isArray(data.adminUsers)) return [];
    return parseAdminUserLogins(data.adminUsers.join(','));
  } catch {
    return [];
  }
}

async function resolveAdminSession(
  req: Request,
  env: WorkerEnvVars,
  effectiveAdminUsers: readonly string[],
): Promise<VerifiedAdminSession | null> {
  const cookieVal = readCookie(req, SESSION_COOKIE);
  if (!cookieVal) return null;
  const tokenSecret = adminSecret(env);
  if (tokenSecret) {
    const verified = await verifySessionCookieValue(cookieVal, tokenSecret);
    if (verified) {
      return {
        auth: 'token',
        label: adminAuthSource(env),
        login: null,
        nonce: verified.nonce,
        exp: verified.exp,
        signingKey: tokenSecret,
      };
    }
  }
  if (isGitHubOAuthEnabled(env, effectiveAdminUsers)) {
    const oauthSecret = (env.GITHUB_OAUTH_CLIENT_SECRET || '').trim();
    const verified = await verifyOAuthSessionCookieValue(cookieVal, oauthSecret, effectiveAdminUsers);
    if (verified) {
      return {
        auth: 'github',
        label: `GitHub @${verified.login}`,
        login: verified.login,
        nonce: verified.nonce,
        exp: verified.exp,
        signingKey: oauthSecret,
      };
    }
  }
  return null;
}

export async function deriveCsrfToken(secret: string, nonce: string): Promise<string> {
  return hmacHex(secret, enc.encode(`litecr-admin-csrf:${nonce}`));
}

function checkSameOrigin(req: Request, url: URL): boolean {
  const origin = req.headers.get('origin');
  if (origin && origin !== url.origin) return false;
  const secFetch = (req.headers.get('sec-fetch-site') || '').toLowerCase();
  if (secFetch && secFetch !== 'same-origin' && secFetch !== 'none') return false;
  return true;
}

function securityHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    'cache-control': 'no-store',
    'referrer-policy': 'same-origin',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    ...extra,
  };
}

function htmlResponse(
  body: string,
  opts: { status?: number; headers?: Record<string, string>; cspNonce?: string } = {},
): Response {
  const scriptSrc = opts.cspNonce ? `'nonce-${opts.cspNonce}'` : `'none'`;
  return new Response(body, {
    status: opts.status ?? 200,
    headers: securityHeaders({
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy':
        `default-src 'none'; style-src 'unsafe-inline'; script-src ${scriptSrc}; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
      ...opts.headers,
    }),
  });
}

function jsonResponse(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: securityHeaders({
      'content-type': 'application/json; charset=utf-8',
      ...headers,
    }),
  });
}

function safeJsonForScript(data: unknown): string {
  return JSON.stringify(data).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

const ADMIN_CSS = `
  :root {
    color-scheme: light dark;
    --bg: #0b0f17; --surface: #111827; --surface2: #0d1424; --border: #243045;
    --fg: #f1f5f9; --muted: #94a3b8; --accent: #10b981; --accent-soft: rgba(16,185,129,0.12);
    --cyan: #06b6d4; --warn: #f59e0b; --danger: #f87171; --ok: #34d399;
    --badge-bg: rgba(148,163,184,0.15); --badge-ok: rgba(16,185,129,0.18);
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f8fafc; --surface: #ffffff; --surface2: #f8fafc; --border: #dbe3ee;
      --fg: #0f172a; --muted: #64748b; --accent: #059669; --accent-soft: rgba(5,150,105,0.08);
      --cyan: #0891b2; --warn: #d97706; --danger: #dc2626; --ok: #059669;
      --badge-bg: rgba(100,116,139,0.12); --badge-ok: rgba(5,150,105,0.14);
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--fg); -webkit-font-smoothing: antialiased; }
  .wrap { max-width: 900px; margin: 0 auto; padding: 24px 18px 64px; }
  .login-wrap { max-width: 420px; min-height: 100vh; margin: 0 auto; padding: 24px 16px; display: flex; align-items: center; justify-content: center; }
  .login-wrap > .card { width: 100%; margin-bottom: 0; }
  .topbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
  .brand { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .brand h1 { margin: 0; font-size: 20px; font-weight: 700; letter-spacing: -0.02em; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .tabs { display: inline-flex; gap: 4px; padding: 4px; border-radius: 10px; background: var(--surface); border: 1px solid var(--border); margin-bottom: 18px; max-width: 100%; overflow-x: auto; }
  .tab { display: inline-flex; align-items: center; gap: 7px; padding: 7px 14px; border-radius: 7px; border: none; background: transparent; color: var(--muted); font: 600 13px/1.2 inherit; cursor: pointer; white-space: nowrap; }
  .tab:hover { color: var(--fg); }
  .tab.active { background: var(--surface2); color: var(--fg); box-shadow: 0 1px 2px rgba(0,0,0,0.18); border: 1px solid var(--border); padding: 6px 13px; }
  .tab-count { font-size: 11px; font-weight: 700; padding: 1px 6px; border-radius: 999px; background: var(--badge-bg); color: var(--muted); }
  .tab.active .tab-count { background: var(--badge-ok); color: var(--ok); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 22px; margin-bottom: 16px; }
  .card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }
  h2 { margin: 0 0 4px; font-size: 16px; font-weight: 700; letter-spacing: -0.01em; }
  .sub { margin: 0; font-size: 13px; color: var(--muted); }
  .pill { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; background: var(--badge-bg); color: var(--muted); white-space: nowrap; flex-shrink: 0; }
  .pill-ok { background: var(--badge-ok); color: var(--ok); }
  .pill-warn { background: rgba(245,158,11,0.18); color: var(--warn); }
  .pill-err { background: rgba(248,113,113,0.18); color: var(--danger); }
  .pill-cyan { background: rgba(6,182,212,0.16); color: var(--cyan); }
  .dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: var(--muted); }
  .dot-ok { background: var(--ok); }
  .dot-err { background: var(--danger); }
  .btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 9px 16px; border-radius: 8px; border: 1px solid transparent; background: var(--accent); color: #fff; font-weight: 600; font-size: 13px; cursor: pointer; text-decoration: none; transition: opacity 0.12s ease; }
  .btn:hover:not(:disabled) { opacity: 0.92; }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-sec { background: transparent; color: var(--fg); border-color: var(--border); }
  .btn-sec:hover:not(:disabled) { background: var(--surface2); }
  .btn-danger { background: transparent; color: var(--danger); border-color: rgba(248,113,113,0.4); }
  .btn-danger:hover:not(:disabled) { background: rgba(248,113,113,0.1); }
  .btn-sm { padding: 5px 10px; font-size: 12px; }
  .btn-link { background: none; border: none; padding: 0; color: var(--muted); font: 500 12px inherit; cursor: pointer; text-decoration: underline; text-underline-offset: 2px; }
  .btn-link:hover { color: var(--fg); }
  .btn-gh { width: 100%; padding: 10px 14px; background: #24292f; color: #f8fafc; border-color: #3d444d; font-size: 14px; }
  .btn-gh:hover { background: #2f363d; opacity: 1; }
  @media (prefers-color-scheme: light) {
    .btn-gh { background: #1f2328; color: #ffffff; border-color: #1f2328; }
    .btn-gh:hover { background: #32383f; }
  }
  .divider { display: flex; align-items: center; gap: 10px; margin: 16px 0; color: var(--muted); font-size: 12px; }
  .divider::before, .divider::after { content: ''; flex: 1; height: 1px; background: var(--border); }
  .field { margin-bottom: 16px; }
  .field:last-child { margin-bottom: 0; }
  .field-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }
  label { font-weight: 600; font-size: 13px; color: var(--fg); }
  input[type=text], input[type=password], input[type=number], select, textarea {
    width: 100%; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--surface2); color: var(--fg); font: 13.5px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    outline: none; transition: border-color 0.12s ease, box-shadow 0.12s ease;
  }
  input[type=text]:focus, input[type=password]:focus, input[type=number]:focus, select:focus, textarea:focus {
    border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft);
  }
  .mono-input { font-family: ui-monospace, SFMono-Regular, Menlo, monospace !important; font-size: 13px !important; }
  textarea { min-height: 130px; resize: vertical; line-height: 1.45; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  .hint { font-size: 12px; color: var(--muted); margin-top: 5px; }
  .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .row-3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; }
  @media (max-width: 600px) { .row-2, .row-3 { grid-template-columns: 1fr; } }
  .choice-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  @media (max-width: 600px) { .choice-grid { grid-template-columns: 1fr; } }
  .choice-card {
    position: relative; display: flex; flex-direction: column; gap: 3px; text-align: left;
    padding: 12px 14px; border-radius: 10px; border: 1px solid var(--border);
    background: var(--surface2); color: var(--fg); cursor: pointer; transition: border-color 0.12s ease, background 0.12s ease;
  }
  .choice-card:hover { border-color: var(--muted); }
  .choice-card.selected { border-color: var(--accent); background: var(--accent-soft); }
  .choice-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .choice-title { font-weight: 600; font-size: 13.5px; }
  .choice-radio { width: 15px; height: 15px; border-radius: 50%; border: 2px solid var(--border); flex-shrink: 0; position: relative; }
  .choice-card.selected .choice-radio { border-color: var(--accent); }
  .choice-card.selected .choice-radio::after { content: ''; position: absolute; inset: 2.5px; border-radius: 50%; background: var(--accent); }
  .choice-desc { font-size: 12px; color: var(--muted); line-height: 1.4; }
  .toggle-row { display: flex; justify-content: space-between; align-items: center; gap: 16px; padding: 12px 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface2); }
  .toggle-title { font-weight: 600; font-size: 13.5px; }
  .toggle-desc { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .switch { position: relative; display: inline-block; width: 42px; height: 24px; flex-shrink: 0; }
  .switch input { opacity: 0; width: 0; height: 0; position: absolute; }
  .switch-slider { position: absolute; inset: 0; border-radius: 999px; background: var(--border); cursor: pointer; transition: background 0.15s ease; }
  .switch-slider::before { content: ''; position: absolute; width: 18px; height: 18px; left: 3px; top: 3px; border-radius: 50%; background: #ffffff; transition: transform 0.15s ease; }
  .switch input:checked + .switch-slider { background: var(--accent); }
  .switch input:checked + .switch-slider::before { transform: translateX(18px); }
  .switch input:focus-visible + .switch-slider { box-shadow: 0 0 0 3px var(--accent-soft); }
  .subpanel { margin-top: 14px; padding: 16px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface2); }
  .subpanel-title { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin: 0 0 12px; }
  .step-box { padding: 12px 14px; border-radius: 9px; border: 1px solid var(--border); background: var(--surface); margin-bottom: 10px; }
  .step-box:last-child { margin-bottom: 0; }
  .step-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .step-check { display: flex; align-items: center; gap: 9px; font-weight: 600; font-size: 13.5px; cursor: pointer; }
  .step-check input[type=checkbox] { width: 16px; height: 16px; accent-color: var(--accent); cursor: pointer; }
  .step-body { margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border); }
  .hidden { display: none !important; }
  .ai-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  @media (max-width: 680px) { .ai-grid { grid-template-columns: 1fr; } }
  .ai-card { background: var(--surface2); border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 10px; }
  .ai-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
  .ai-name { font-weight: 700; font-size: 14px; }
  .ai-sub { font-size: 12px; color: var(--muted); margin-top: 1px; }
  .ai-input-row { display: flex; gap: 6px; align-items: center; }
  .ai-input-row input { flex: 1; min-width: 0; }
  .ai-warn { font-size: 12px; color: var(--danger); }
  .ai-endpoint-wrap { display: flex; flex-direction: column; gap: 5px; }
  .ai-endpoint-wrap label { font-size: 12px; font-weight: 500; color: var(--muted); }
  .save-bar {
    display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
    padding: 13px 18px; border-radius: 12px; background: var(--surface); border: 1px solid var(--border);
    margin-top: 4px;
  }
  .save-bar.dirty { border-color: var(--accent); }
  .save-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .notice-box { padding: 10px 12px; border-radius: 8px; background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.35); color: var(--warn); font-size: 12.5px; margin-bottom: 12px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(125px, 1fr)); gap: 10px; margin-bottom: 16px; }
  .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .kpi-label { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-size: 24px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }
  .secret-list { list-style: none; margin: 0; padding: 0; }
  .secret-item { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 11px 0; border-bottom: 1px solid var(--border); font-size: 13px; }
  .secret-item:last-child { border-bottom: none; padding-bottom: 0; }
  .secret-item:first-child { padding-top: 0; }
  .secret-name { font-weight: 600; font-size: 13.5px; }
  .secret-note { font-size: 12px; color: var(--muted); margin-top: 1px; }
  .meta-list { display: grid; gap: 10px; }
  .meta-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; padding-bottom: 10px; border-bottom: 1px solid var(--border); font-size: 13px; }
  .meta-row:last-child { border-bottom: none; padding-bottom: 0; }
  .meta-key { color: var(--muted); }
  .meta-val { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--fg); font-size: 12.5px; word-break: break-all; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); white-space: nowrap; }
  td.mono, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .detail-cell { max-width: 260px; word-break: break-word; color: var(--muted); font-size: 12px; }
  .banner { display: none; padding: 11px 14px; border-radius: 9px; margin-bottom: 16px; font-size: 13px; font-weight: 500; }
  .banner.show { display: block; }
  .banner-ok { background: var(--badge-ok); color: var(--ok); border: 1px solid rgba(16,185,129,0.35); }
  .banner-err { background: rgba(248,113,113,0.14); color: var(--danger); border: 1px solid rgba(248,113,113,0.35); }
  .err { color: var(--danger); font-weight: 600; font-size: 13px; margin: 0 0 12px; }
  .empty { padding: 14px 4px; color: var(--muted); font-size: 13px; }
  .inline-form { margin: 0; display: inline; }
`;

const GITHUB_ICON_SVG = '<svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>';

function renderLoginPage(opts: {
  authSource: 'ADMIN_TOKEN' | 'RUNNER_TOKEN' | 'none';
  oauthEnabled: boolean;
  oauthPartial?: boolean;
  error?: string;
}): string {
  const errHtml = opts.error ? `<p class="err">${escapeHtml(opts.error)}</p>` : '';
  const hasToken = opts.authSource !== 'none';
  const hint = opts.oauthEnabled && !hasToken
    ? 'Sign in with an authorized GitHub account to manage LiteCR.'
    : opts.oauthEnabled
      ? 'Sign in with your GitHub account or access token to manage LiteCR.'
      : 'Sign in with your dashboard access token to manage LiteCR.';

  const oauthBlock = opts.oauthEnabled
    ? `<a class="btn btn-gh" href="/admin/oauth/login">${GITHUB_ICON_SVG}<span>Sign in with GitHub</span></a>`
    : '';
  const dividerBlock = opts.oauthEnabled && hasToken
    ? '<div class="divider">or sign in with access token</div>'
    : '';
  const tokenBlock = hasToken
    ? `<form method="POST" action="/admin/login">
          <div class="field">
            <div class="field-head"><label for="token">Access Token</label></div>
            <input id="token" name="token" type="password" required${opts.oauthEnabled ? '' : ' autofocus'} autocomplete="current-password" placeholder="Enter your access token…">
          </div>
          <button class="btn" type="submit" style="width:100%">Sign In</button>
        </form>`
    : '';
  const partialHint = opts.oauthPartial
    ? '<p class="hint" style="margin-top:12px">GitHub sign-in is only partially set up. Add the OAuth client credentials and at least one admin username to enable it.</p>'
    : '';

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LiteCR — Sign In</title><style>${ADMIN_CSS}</style></head><body>
    <div class="login-wrap">
      <div class="card">
        <div class="brand" style="margin-bottom:6px"><h1>LiteCR</h1><span class="pill pill-cyan">Dashboard</span></div>
        <p class="sub" style="margin-bottom:16px">${hint}</p>
        ${errHtml}
        ${oauthBlock}
        ${dividerBlock}
        ${tokenBlock}
        ${partialHint}
        <p class="hint" style="margin-top:14px">Sessions stay signed in for 12 hours using an encrypted browser cookie.</p>
      </div>
    </div>
  </body></html>`;
}

function renderDashboardPage(payload: {
  state: AdminHubState;
  secrets: SecretStatusItem[];
  aiSecrets: AiSecretStatusItem[];
  authSource: 'ADMIN_TOKEN' | 'RUNNER_TOKEN' | 'none';
  authLabel: string;
  authUser: string | null;
  csrf: string;
}, nonce: string): string {
  const botSlug = payload.state.config.readonly.botSlug || 'litecr';
  const initialJson = safeJsonForScript({
    status: payload.state.status,
    config: payload.state.config,
    secrets: payload.secrets,
    aiSecrets: payload.aiSecrets,
    authSource: payload.authSource,
    authLabel: payload.authLabel,
    authUser: payload.authUser,
  });
  const authPill = payload.authUser
    ? `<span class="pill pill-ok" id="hdr-auth">@${escapeHtml(payload.authUser)}</span>`
    : `<span class="pill" id="hdr-auth">Token session</span>`;

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LiteCR Settings — ${escapeHtml(botSlug)}</title><style>${ADMIN_CSS}</style></head><body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <h1>LiteCR</h1>
        <span class="pill pill-cyan" id="hdr-bot">@${escapeHtml(botSlug)}</span>
        ${authPill}
      </div>
      <div class="actions">
        <form class="inline-form" method="POST" action="/admin/logout">
          <input type="hidden" name="csrf" value="${escapeHtml(payload.csrf)}">
          <button class="btn btn-sec btn-sm" type="submit">Sign out</button>
        </form>
      </div>
    </header>

    <nav class="tabs" role="tablist" aria-label="Dashboard sections">
      <button class="tab active" type="button" role="tab" aria-selected="true" data-tab="settings">Settings</button>
      <button class="tab" type="button" role="tab" aria-selected="false" data-tab="activity">Activity <span class="tab-count" id="tab-activity-count">0</span></button>
      <button class="tab" type="button" role="tab" aria-selected="false" data-tab="system">System</button>
    </nav>

    <div id="banner" class="banner" role="status" aria-live="polite"></div>

    <div class="tab-panel active" id="panel-settings" role="tabpanel">
      <form id="settings-form">
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Review Behavior</h2>
              <p class="sub">Control how reviews are posted and which pull requests are reviewed automatically.</p>
            </div>
          </div>

          <div class="field">
            <div class="field-head"><label>Review strictness</label></div>
            <div class="choice-grid" id="check-choices">
              <button class="choice-card" type="button" data-check="off">
                <div class="choice-top"><span class="choice-title">Comments only</span><span class="choice-radio"></span></div>
                <div class="choice-desc">Post inline review comments without creating a GitHub status check.</div>
              </button>
              <button class="choice-card" type="button" data-check="info">
                <div class="choice-top"><span class="choice-title">Neutral check</span><span class="choice-radio"></span></div>
                <div class="choice-desc">Post inline comments alongside a neutral GitHub check.</div>
              </button>
              <button class="choice-card" type="button" data-check="strict">
                <div class="choice-top"><span class="choice-title">Block on issues</span><span class="choice-radio"></span></div>
                <div class="choice-desc">Fail the GitHub check whenever blocking issues are found.</div>
              </button>
              <button class="choice-card" type="button" data-check="full">
                <div class="choice-top"><span class="choice-title">Full review &amp; approval</span><span class="choice-radio"></span></div>
                <div class="choice-desc">Approve clean PRs or request changes on blockers, plus a gating check.</div>
              </button>
            </div>
          </div>

          <div class="field">
            <div class="field-head"><label for="f-authors">Auto-review authors</label></div>
            <input id="f-authors" type="text" placeholder="Everyone (or comma-separated GitHub usernames, e.g. alice, bob)">
            <div class="hint">Leave blank to review pull requests from any author automatically.</div>
          </div>

          <div class="field">
            <div class="toggle-row">
              <div>
                <div class="toggle-title">PR architecture diagrams</div>
                <div class="toggle-desc">Automatically generate and attach visual diagrams for substantial code changes.</div>
              </div>
              <label class="switch" aria-label="Enable PR architecture diagrams">
                <input id="f-diagrams" type="checkbox">
                <span class="switch-slider"></span>
              </label>
            </div>
          </div>

          <div class="field hidden" id="wrap-diagram-branch">
            <div class="field-head"><label for="f-branch">Diagram storage branch</label></div>
            <input id="f-branch" class="mono-input" type="text" placeholder="pr-review-bot-assets">
            <div class="hint">Dedicated orphan branch used to store generated diagram images.</div>
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h2>Execution &amp; AI Model</h2>
              <p class="sub">Choose where pull request reviews run and which AI model powers in-Worker reviews.</p>
            </div>
          </div>

          <div id="custom-routing-notice" class="notice-box hidden">
            A custom multi-rule routing setup is currently active. Pick one of the standard modes below to replace it, or edit it in Custom routing.
          </div>

          <div class="choice-grid" id="mode-choices">
            <button class="choice-card" type="button" data-mode="worker">
              <div class="choice-top"><span class="choice-title">Cloudflare Worker</span><span class="choice-radio"></span></div>
              <div class="choice-desc">Zero-server. Runs reviews directly here using your AI API key below.</div>
            </button>
            <button class="choice-card" type="button" data-mode="self-hosted">
              <div class="choice-top"><span class="choice-title">Self-Hosted Runner</span><span class="choice-radio"></span></div>
              <div class="choice-desc">Dispatches reviews to your own connected machine with full repo checkout.</div>
            </button>
            <button class="choice-card" type="button" data-mode="github-actions">
              <div class="choice-top"><span class="choice-title">GitHub Actions</span><span class="choice-radio"></span></div>
              <div class="choice-desc">Runs reviews inside a dedicated GitHub Actions runner repository.</div>
            </button>
            <button class="choice-card" type="button" data-mode="cascade">
              <div class="choice-top"><span class="choice-title">Automatic Fallback</span><span class="choice-radio"></span></div>
              <div class="choice-desc">Prefer your runners first, then fall back automatically if offline or busy.</div>
            </button>
          </div>

          <div class="subpanel hidden" id="mode-panel-worker">
            <div class="subpanel-title">Cloudflare Worker Model</div>
            <div class="row-2 field">
              <div>
                <div class="field-head"><label for="w-provider">AI Provider</label></div>
                <select id="w-provider">
                  <option value="anthropic">Anthropic</option>
                  <option value="openai">OpenAI</option>
                  <option value="google">Google Gemini</option>
                  <option value="compatible">OpenAI-Compatible</option>
                </select>
              </div>
              <div>
                <div class="field-head"><label for="w-model">Model name</label></div>
                <input id="w-model" class="mono-input" type="text" placeholder="claude-sonnet-5-5">
              </div>
            </div>
            <div class="row-2">
              <div>
                <div class="field-head"><label for="w-concurrency">Max concurrent reviews</label></div>
                <input id="w-concurrency" type="number" min="1" max="16" value="2">
              </div>
              <div>
                <div class="field-head"><label for="w-maxdiff">Max diff size (KB)</label></div>
                <input id="w-maxdiff" type="number" min="10" max="5000" value="300">
              </div>
            </div>
          </div>

          <div class="subpanel hidden" id="mode-panel-self-hosted">
            <div class="subpanel-title">Self-Hosted Runner</div>
            <div class="field">
              <div class="field-head"><label for="sh-offline">Offline grace period (seconds)</label></div>
              <input id="sh-offline" type="number" min="5" max="3600" value="60">
              <div class="hint">How long to wait for a briefly disconnected runner before treating it as offline.</div>
            </div>
          </div>

          <div class="subpanel hidden" id="mode-panel-github-actions">
            <div class="subpanel-title">GitHub Actions Runner</div>
            <div class="field">
              <div class="field-head"><label for="gh-repo">Runner repository</label></div>
              <input id="gh-repo" class="mono-input" type="text" placeholder="owner/pr-review-runner">
              <div class="hint">Repository containing your review runner workflow.</div>
            </div>
            <div class="row-3 field">
              <div>
                <div class="field-head"><label for="gh-workflow">Workflow file</label></div>
                <input id="gh-workflow" class="mono-input" type="text" placeholder="review.yml">
              </div>
              <div>
                <div class="field-head"><label for="gh-ref">Branch</label></div>
                <input id="gh-ref" class="mono-input" type="text" placeholder="main">
              </div>
              <div>
                <div class="field-head"><label for="gh-concurrency">Max concurrent</label></div>
                <input id="gh-concurrency" type="number" min="1" max="16" value="2">
              </div>
            </div>
            <div class="field">
              <div class="toggle-row">
                <div>
                  <div class="toggle-title">Keep warm runner pool</div>
                  <div class="toggle-desc">Keep idle Actions runners ready between reviews for faster startup.</div>
                </div>
                <label class="switch" aria-label="Keep warm runner pool">
                  <input id="gh-pool" type="checkbox">
                  <span class="switch-slider"></span>
                </label>
              </div>
            </div>
            <div class="row-2 hidden" id="gh-pool-fields">
              <div>
                <div class="field-head"><label for="gh-pool-idle">Idle timeout (seconds)</label></div>
                <input id="gh-pool-idle" type="number" min="10" max="3600" value="300">
              </div>
              <div>
                <div class="field-head"><label for="gh-pool-min">Minimum idle runners</label></div>
                <input id="gh-pool-min" type="number" min="0" max="8" value="1">
              </div>
            </div>
          </div>

          <div class="subpanel hidden" id="mode-panel-cascade">
            <div class="subpanel-title">Fallback Order</div>
            <div class="step-box">
              <div class="step-head">
                <label class="step-check"><input id="c-use-sh" type="checkbox"><span>1. Self-Hosted Runner</span></label>
                <span class="pill">Preferred</span>
              </div>
              <div class="step-body hidden" id="c-sh-body">
                <div class="field-head"><label for="c-sh-offline">Offline grace period (seconds)</label></div>
                <input id="c-sh-offline" type="number" min="5" max="3600" value="60">
              </div>
            </div>
            <div class="step-box">
              <div class="step-head">
                <label class="step-check"><input id="c-use-gh" type="checkbox"><span>2. GitHub Actions</span></label>
                <span class="pill">Secondary</span>
              </div>
              <div class="step-body hidden" id="c-gh-body">
                <div class="row-2 field">
                  <div>
                    <div class="field-head"><label for="c-gh-repo">Runner repository</label></div>
                    <input id="c-gh-repo" class="mono-input" type="text" placeholder="owner/pr-review-runner">
                  </div>
                  <div>
                    <div class="field-head"><label for="c-gh-concurrency">Max concurrent</label></div>
                    <input id="c-gh-concurrency" type="number" min="1" max="16" value="2">
                  </div>
                </div>
                <div class="toggle-row">
                  <div>
                    <div class="toggle-title">Warm runner pool</div>
                    <div class="toggle-desc">Keep runners warm for subsequent pull requests.</div>
                  </div>
                  <label class="switch" aria-label="Enable warm runner pool for fallback">
                    <input id="c-gh-pool" type="checkbox">
                    <span class="switch-slider"></span>
                  </label>
                </div>
              </div>
            </div>
            <div class="step-box">
              <div class="step-head">
                <label class="step-check"><input id="c-use-w" type="checkbox"><span>3. Cloudflare Worker</span></label>
                <span class="pill">Zero-server fallback</span>
              </div>
              <div class="step-body hidden" id="c-w-body">
                <div class="row-2">
                  <div>
                    <div class="field-head"><label for="c-w-provider">AI Provider</label></div>
                    <select id="c-w-provider">
                      <option value="anthropic">Anthropic</option>
                      <option value="openai">OpenAI</option>
                      <option value="google">Google Gemini</option>
                      <option value="compatible">OpenAI-Compatible</option>
                    </select>
                  </div>
                  <div>
                    <div class="field-head"><label for="c-w-model">Model name</label></div>
                    <input id="c-w-model" class="mono-input" type="text" placeholder="claude-sonnet-5-5">
                  </div>
                </div>
              </div>
            </div>
            <div class="field" style="margin-top:12px">
              <div class="field-head"><label for="c-after">Wait before falling back (seconds)</label></div>
              <input id="c-after" type="number" min="10" max="3600" value="180">
            </div>
          </div>

          <div class="subpanel hidden" id="mode-panel-custom">
            <div class="subpanel-title">Custom Routing Rule</div>
            <textarea id="f-provider-raw" spellcheck="false"></textarea>
            <div class="hint" id="custom-routing-hint">Used for advanced rules such as splitting public and private repositories.</div>
          </div>

          <div style="margin-top:10px;display:flex;justify-content:flex-end">
            <button class="btn-link" type="button" id="btn-toggle-custom">Advanced custom routing…</button>
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h2>AI API Keys</h2>
              <p class="sub">Credentials used for in-Worker reviews. Keys are encrypted at rest and never shown again after saving.</p>
            </div>
          </div>
          <div class="ai-grid" id="ai-providers-grid"></div>
          <div class="hint" style="margin-top:10px">Leave a key blank to keep it unchanged. Using a custom endpoint requires saving an API key for that provider here.</div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h2>Access &amp; Notifications</h2>
              <p class="sub">Control who can sign in to this dashboard and where failure alerts are delivered.</p>
            </div>
          </div>
          <div class="row-2">
            <div class="field">
              <div class="field-head"><label for="f-admin-users">Dashboard admins</label></div>
              <input id="f-admin-users" type="text" placeholder="alice, bob">
              <div class="hint">Comma-separated GitHub usernames allowed to sign in with GitHub.</div>
            </div>
            <div class="field">
              <div class="field-head"><label for="f-webhook">Failure alert webhook</label></div>
              <input id="f-webhook" class="mono-input" type="text" placeholder="https://hooks.slack.com/... (optional)">
              <div class="hint">Optional HTTPS URL notified when a review fails or gets stuck.</div>
            </div>
          </div>
        </section>

        <div class="save-bar">
          <div class="save-left">
            <button class="btn" type="submit" id="btn-save">Save changes</button>
            <span class="pill pill-warn hidden" id="dirty-pill">Unsaved changes</span>
          </div>
          <button class="btn btn-danger btn-sm" type="button" id="btn-reset">Reset to defaults</button>
        </div>
      </form>
    </div>

    <div class="tab-panel" id="panel-activity" role="tabpanel">
      <div class="card-head" style="margin-bottom:14px">
        <div>
          <h2>Live Activity</h2>
          <p class="sub">Connected review runners and recent pull request reviews.</p>
        </div>
        <div class="actions">
          <button class="btn btn-sec btn-sm" type="button" id="btn-refresh">Refresh</button>
          <button class="btn btn-sec btn-sm" type="button" id="btn-reconcile">Scan Open PRs</button>
        </div>
      </div>

      <section class="kpis" id="kpis">
        <div class="kpi"><div class="kpi-label">Runners Online</div><div class="kpi-val" id="kpi-runners">0</div></div>
        <div class="kpi"><div class="kpi-label">Pending</div><div class="kpi-val" id="kpi-pending">0</div></div>
        <div class="kpi"><div class="kpi-label">In Progress</div><div class="kpi-val" id="kpi-assigned">0</div></div>
        <div class="kpi"><div class="kpi-label">Completed</div><div class="kpi-val" id="kpi-done">0</div></div>
        <div class="kpi"><div class="kpi-label">Skipped</div><div class="kpi-val" id="kpi-skipped">0</div></div>
        <div class="kpi"><div class="kpi-label">Failed</div><div class="kpi-val" id="kpi-failed">0</div></div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2>Connected Runners</h2>
            <p class="sub">Self-hosted machines and warm Actions workers currently ready to pick up reviews.</p>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Group</th><th>Capacity</th><th>Status</th><th>Connected Since</th></tr></thead>
            <tbody id="runners-body"></tbody>
          </table>
        </div>
        <div id="booting-wrap" class="hint" style="margin-top:10px"></div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2>Recent Reviews</h2>
            <p class="sub">Latest 20 pull request review jobs.</p>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Pull Request</th><th>Commit</th><th>Trigger</th><th>Status</th><th>Attempts</th><th>Detail</th><th>Updated</th></tr></thead>
            <tbody id="tasks-body"></tbody>
          </table>
        </div>
      </section>
    </div>

    <div class="tab-panel" id="panel-system" role="tabpanel">
      <section class="card">
        <div class="card-head">
          <div>
            <h2>Service Readiness</h2>
            <p class="sub">Core credentials managed on the hosting platform. Values are never readable from the browser.</p>
          </div>
        </div>
        <ul class="secret-list" id="secret-list"></ul>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2>Instance Details</h2>
            <p class="sub">Read-only identity and connection settings for this deployment.</p>
          </div>
        </div>
        <div class="meta-list" id="readonly-meta"></div>
      </section>
    </div>
  </div>

  <script type="application/json" id="initial-state">${initialJson}</script>
  <script nonce="${nonce}">
    (function () {
      var CSRF = ${safeJsonForScript(payload.csrf)};
      var state = JSON.parse(document.getElementById('initial-state').textContent || '{}');
      var selectedCheck = 'info';
      var selectedMode = 'worker';
      var originalProviderSpec = null;
      var providerDirty = false;
      var formDirty = false;
      var expandedEndpoints = {};

      var MODEL_PLACEHOLDERS = {
        anthropic: 'claude-sonnet-5-5',
        openai: 'gpt-5',
        google: 'gemini-2.5-flash',
        compatible: 'deepseek-chat'
      };
      var PROVIDER_SUBTITLES = {
        anthropic: 'Claude models',
        openai: 'GPT & reasoning models',
        google: 'Gemini models',
        compatible: 'OpenRouter, AI Gateway, LiteLLM, vLLM'
      };
      var SECRET_LABELS = {
        GITHUB_APP_PRIVATE_KEY: ['GitHub App Key', 'Signs GitHub API requests as your bot'],
        GITHUB_WEBHOOK_SECRET: ['Webhook Verification', 'Verifies incoming GitHub webhook payloads'],
        RUNNER_TOKEN: ['Runner Authentication', 'Authenticates connected self-hosted runners'],
        ADMIN_TOKEN: ['Access Token Sign-In', 'Optional token password for this dashboard'],
        GITHUB_OAUTH_CLIENT_SECRET: ['GitHub Sign-In', 'Allows admins to sign in with their GitHub account']
      };

      function showBanner(msg, isError) {
        var el = document.getElementById('banner');
        el.textContent = msg;
        el.className = 'banner show ' + (isError ? 'banner-err' : 'banner-ok');
      }

      function setDirty(flag) {
        formDirty = Boolean(flag);
        document.getElementById('dirty-pill').classList.toggle('hidden', !formDirty);
        var bar = document.querySelector('.save-bar');
        if (bar) bar.classList.toggle('dirty', formDirty);
      }

      function clearChildren(el) {
        while (el.firstChild) el.removeChild(el.firstChild);
      }

      function td(text, cls) {
        var cell = document.createElement('td');
        if (cls) cell.className = cls;
        cell.textContent = text;
        return cell;
      }

      function pill(text, kind) {
        var s = document.createElement('span');
        s.className = 'pill' + (kind ? ' pill-' + kind : '');
        s.textContent = text;
        return s;
      }

      function fmtTime(ms) {
        if (!ms) return '—';
        try { return new Date(ms).toLocaleString(); } catch (_) { return String(ms); }
      }

      function splitModel(spec) {
        var s = String(spec || '').trim();
        if (!s) return { provider: 'anthropic', id: 'claude-sonnet-5-5' };
        var i = s.indexOf(':');
        if (i > 0) {
          var p = s.slice(0, i).toLowerCase();
          if (MODEL_PLACEHOLDERS[p]) return { provider: p, id: s.slice(i + 1).trim() };
        }
        return { provider: 'anthropic', id: s };
      }

      function joinModel(provider, id) {
        var p = MODEL_PLACEHOLDERS[provider] ? provider : 'anthropic';
        var m = String(id || '').trim() || MODEL_PLACEHOLDERS[p];
        return p + ':' + m;
      }

      function updateModelPlaceholder(selectId, inputId) {
        var p = document.getElementById(selectId).value;
        document.getElementById(inputId).placeholder = MODEL_PLACEHOLDERS[p] || 'model-id';
      }

      function cloneObj(o) {
        return (o && typeof o === 'object' && !Array.isArray(o)) ? JSON.parse(JSON.stringify(o)) : {};
      }

      function parseProviderToForm(raw) {
        var obj;
        try { obj = JSON.parse(raw || '{"type":"worker"}'); } catch (_) { return { mode: 'custom', raw: String(raw || '') }; }
        if (!obj || typeof obj !== 'object' || Array.isArray(obj) || obj.visibility) {
          return { mode: 'custom', raw: JSON.stringify(obj, null, 2) };
        }
        if (obj.type === 'worker') {
          var wm = splitModel(obj.model);
          return {
            mode: 'worker',
            base: cloneObj(obj),
            provider: wm.provider,
            model: wm.id,
            maxConcurrency: obj.maxConcurrency || 2,
            maxDiffKB: obj.maxDiffKB || 300
          };
        }
        if (obj.type === 'self-hosted') {
          return { mode: 'self-hosted', base: cloneObj(obj), offlineAfter: obj.offlineAfter || 60 };
        }
        if (obj.type === 'github-actions') {
          var poolObj = obj.pool && typeof obj.pool === 'object' && !Array.isArray(obj.pool) ? obj.pool : {};
          return {
            mode: 'github-actions',
            base: cloneObj(obj),
            repo: obj.repo || '',
            workflow: obj.workflow || 'review.yml',
            ref: obj.ref || 'main',
            maxConcurrency: obj.maxConcurrency || 2,
            poolEnabled: Boolean(obj.pool),
            poolIdle: poolObj.idleTimeoutSec || 300,
            poolMinIdle: poolObj.minIdle !== undefined ? poolObj.minIdle : 1
          };
        }
        if (obj.type === 'cascade' && Array.isArray(obj.providers) && obj.providers.length > 0) {
          var order = { 'self-hosted': 1, 'github-actions': 2, worker: 3 };
          var lastOrd = 0;
          var sh = null; var gh = null; var wk = null;
          for (var i = 0; i < obj.providers.length; i++) {
            var child = obj.providers[i];
            if (!child || typeof child !== 'object' || Array.isArray(child) || child.visibility || !order[child.type] || order[child.type] <= lastOrd) {
              return { mode: 'custom', raw: JSON.stringify(obj, null, 2) };
            }
            lastOrd = order[child.type];
            if (child.type === 'self-hosted') sh = child;
            if (child.type === 'github-actions') gh = child;
            if (child.type === 'worker') wk = child;
          }
          var cwm = splitModel(wk && wk.model);
          return {
            mode: 'cascade',
            base: cloneObj(obj),
            after: obj.after || 180,
            useSh: Boolean(sh),
            shOffline: (sh && sh.offlineAfter) || 60,
            useGh: Boolean(gh),
            ghRepo: (gh && gh.repo) || '',
            ghConcurrency: (gh && gh.maxConcurrency) || 2,
            ghPool: Boolean(gh && gh.pool),
            useW: Boolean(wk),
            wProvider: cwm.provider,
            wModel: cwm.id
          };
        }
        return { mode: 'custom', raw: JSON.stringify(obj, null, 2) };
      }

      function buildProviderFromForm() {
        if (selectedMode === 'custom') {
          var raw = document.getElementById('f-provider-raw').value.trim();
          var parsed;
          try { parsed = JSON.parse(raw); } catch (err) { throw new Error('Custom routing rule is not valid JSON: ' + err.message); }
          return JSON.stringify(parsed);
        }
        if (selectedMode === 'worker') {
          var wConc = Math.max(1, parseInt(document.getElementById('w-concurrency').value, 10) || 2);
          var wDiff = Math.max(10, parseInt(document.getElementById('w-maxdiff').value, 10) || 300);
          var wSpec = (originalProviderSpec && originalProviderSpec.type === 'worker') ? cloneObj(originalProviderSpec) : {};
          wSpec.type = 'worker';
          wSpec.model = joinModel(document.getElementById('w-provider').value, document.getElementById('w-model').value);
          wSpec.maxConcurrency = wConc;
          wSpec.maxDiffKB = wDiff;
          return JSON.stringify(wSpec);
        }
        if (selectedMode === 'self-hosted') {
          var off = Math.max(5, parseInt(document.getElementById('sh-offline').value, 10) || 60);
          var shSpec = (originalProviderSpec && originalProviderSpec.type === 'self-hosted') ? cloneObj(originalProviderSpec) : {};
          shSpec.type = 'self-hosted';
          shSpec.offlineAfter = off;
          return JSON.stringify(shSpec);
        }
        if (selectedMode === 'github-actions') {
          var repo = document.getElementById('gh-repo').value.trim();
          if (!repo) throw new Error('Please enter a GitHub Actions runner repository (e.g. owner/pr-review-runner).');
          var spec = (originalProviderSpec && originalProviderSpec.type === 'github-actions') ? cloneObj(originalProviderSpec) : {};
          spec.type = 'github-actions';
          spec.repo = repo;
          spec.workflow = document.getElementById('gh-workflow').value.trim() || 'review.yml';
          spec.ref = document.getElementById('gh-ref').value.trim() || 'main';
          spec.maxConcurrency = Math.max(1, parseInt(document.getElementById('gh-concurrency').value, 10) || 2);
          if (document.getElementById('gh-pool').checked) {
            var poolSpec = (spec.pool && typeof spec.pool === 'object' && !Array.isArray(spec.pool)) ? cloneObj(spec.pool) : {};
            poolSpec.idleTimeoutSec = Math.max(10, parseInt(document.getElementById('gh-pool-idle').value, 10) || 300);
            poolSpec.minIdle = Math.max(0, parseInt(document.getElementById('gh-pool-min').value, 10) || 0);
            spec.pool = poolSpec;
          } else {
            delete spec.pool;
          }
          return JSON.stringify(spec);
        }
        if (selectedMode === 'cascade') {
          var cSpec = (originalProviderSpec && originalProviderSpec.type === 'cascade') ? cloneObj(originalProviderSpec) : {};
          var origChildren = Array.isArray(cSpec.providers) ? cSpec.providers : [];
          var origSh = null; var origGa = null; var origWk = null;
          for (var j = 0; j < origChildren.length; j++) {
            var oc = origChildren[j];
            if (!oc || typeof oc !== 'object' || Array.isArray(oc)) continue;
            if (oc.type === 'self-hosted' && !origSh) origSh = oc;
            if (oc.type === 'github-actions' && !origGa) origGa = oc;
            if (oc.type === 'worker' && !origWk) origWk = oc;
          }
          var list = [];
          if (document.getElementById('c-use-sh').checked) {
            var cShSpec = origSh ? cloneObj(origSh) : {};
            cShSpec.type = 'self-hosted';
            cShSpec.offlineAfter = Math.max(5, parseInt(document.getElementById('c-sh-offline').value, 10) || 60);
            list.push(cShSpec);
          }
          if (document.getElementById('c-use-gh').checked) {
            var cRepo = document.getElementById('c-gh-repo').value.trim();
            if (!cRepo) throw new Error('Please enter a GitHub Actions runner repository for the fallback chain.');
            var ghSpec = origGa ? cloneObj(origGa) : {};
            ghSpec.type = 'github-actions';
            ghSpec.repo = cRepo;
            ghSpec.maxConcurrency = Math.max(1, parseInt(document.getElementById('c-gh-concurrency').value, 10) || 2);
            if (document.getElementById('c-gh-pool').checked) {
              if (!ghSpec.pool || typeof ghSpec.pool !== 'object' || Array.isArray(ghSpec.pool)) {
                ghSpec.pool = true;
              }
            } else {
              delete ghSpec.pool;
            }
            list.push(ghSpec);
          }
          if (document.getElementById('c-use-w').checked) {
            var cWkSpec = origWk ? cloneObj(origWk) : {};
            cWkSpec.type = 'worker';
            cWkSpec.model = joinModel(document.getElementById('c-w-provider').value, document.getElementById('c-w-model').value);
            list.push(cWkSpec);
          }
          if (!list.length) throw new Error('Select at least one runner in Automatic Fallback.');
          cSpec.type = 'cascade';
          cSpec.after = Math.max(10, parseInt(document.getElementById('c-after').value, 10) || 180);
          cSpec.providers = list;
          return JSON.stringify(cSpec);
        }
        return '{"type":"worker"}';
      }

      function selectCheck(val) {
        selectedCheck = val || 'info';
        document.querySelectorAll('#check-choices .choice-card').forEach(function (card) {
          card.classList.toggle('selected', card.getAttribute('data-check') === selectedCheck);
        });
      }

      function selectMode(mode) {
        selectedMode = mode;
        document.querySelectorAll('#mode-choices .choice-card').forEach(function (card) {
          card.classList.toggle('selected', card.getAttribute('data-mode') === mode);
        });
        ['worker', 'self-hosted', 'github-actions', 'cascade', 'custom'].forEach(function (m) {
          document.getElementById('mode-panel-' + m).classList.toggle('hidden', m !== mode);
        });
        document.getElementById('custom-routing-notice').classList.toggle('hidden', mode !== 'custom');
        document.getElementById('btn-toggle-custom').textContent = mode === 'custom'
          ? 'Switch back to standard mode'
          : 'Advanced custom routing…';
      }

      function syncConditionalPanels() {
        document.getElementById('wrap-diagram-branch').classList.toggle('hidden', !document.getElementById('f-diagrams').checked);
        document.getElementById('gh-pool-fields').classList.toggle('hidden', !document.getElementById('gh-pool').checked);
        document.getElementById('c-sh-body').classList.toggle('hidden', !document.getElementById('c-use-sh').checked);
        document.getElementById('c-gh-body').classList.toggle('hidden', !document.getElementById('c-use-gh').checked);
        document.getElementById('c-w-body').classList.toggle('hidden', !document.getElementById('c-use-w').checked);
      }

      function renderStatus() {
        var st = state.status || { counts: {}, runners: [], booting: [], recent: [] };
        var counts = st.counts || {};
        var runnersLen = (st.runners || []).length;
        document.getElementById('kpi-runners').textContent = String(runnersLen);
        document.getElementById('kpi-pending').textContent = String(counts.pending || 0);
        document.getElementById('kpi-assigned').textContent = String(counts.assigned || 0);
        document.getElementById('kpi-done').textContent = String(counts.done || 0);
        document.getElementById('kpi-skipped').textContent = String(counts.skipped || 0);
        document.getElementById('kpi-failed').textContent = String(counts.failed || 0);
        var activeNum = (counts.pending || 0) + (counts.assigned || 0);
        document.getElementById('tab-activity-count').textContent = activeNum > 0
          ? String(activeNum) + ' active'
          : String(runnersLen) + (runnersLen === 1 ? ' runner' : ' runners');

        var rb = document.getElementById('runners-body');
        clearChildren(rb);
        if (!st.runners || !st.runners.length) {
          var trEmpty = document.createElement('tr');
          var tdEmpty = document.createElement('td');
          tdEmpty.colSpan = 5;
          tdEmpty.className = 'empty';
          tdEmpty.textContent = 'No runners currently connected.';
          trEmpty.appendChild(tdEmpty);
          rb.appendChild(trEmpty);
        } else {
          st.runners.forEach(function (r) {
            var tr = document.createElement('tr');
            tr.appendChild(td(r.name || r.id, 'mono'));
            tr.appendChild(td(r.group || 'default', 'mono'));
            tr.appendChild(td(String(r.capacity)));
            var tdState = document.createElement('td');
            tdState.appendChild(pill(r.draining ? 'Draining' : 'Online', r.draining ? 'warn' : 'ok'));
            tr.appendChild(tdState);
            tr.appendChild(td(fmtTime(r.since)));
            rb.appendChild(tr);
          });
        }

        var bw = document.getElementById('booting-wrap');
        if (st.booting && st.booting.length) {
          bw.textContent = 'Starting warm-pool workers: ' + st.booting.map(function (b) {
            return b.provider + ' (' + b.id.slice(0, 8) + ', started ' + fmtTime(b.started_at) + ')';
          }).join('; ');
        } else {
          bw.textContent = '';
        }

        var tb = document.getElementById('tasks-body');
        clearChildren(tb);
        if (!st.recent || !st.recent.length) {
          var trNo = document.createElement('tr');
          var tdNo = document.createElement('td');
          tdNo.colSpan = 8;
          tdNo.className = 'empty';
          tdNo.textContent = 'No pull request reviews recorded yet.';
          trNo.appendChild(tdNo);
          tb.appendChild(trNo);
        } else {
          st.recent.forEach(function (t) {
            var tr = document.createElement('tr');
            tr.appendChild(td('#' + t.id, 'mono'));
            tr.appendChild(td(t.repo + '#' + t.pr, 'mono'));
            tr.appendChild(td(t.head_sha ? t.head_sha.slice(0, 7) : '—', 'mono'));
            tr.appendChild(td(t.trigger));
            var tdSt = document.createElement('td');
            var kind = t.state === 'done' ? 'ok' : t.state === 'failed' ? 'err' : (t.state === 'pending' || t.state === 'assigned') ? 'warn' : '';
            tdSt.appendChild(pill(t.state, kind));
            tr.appendChild(tdSt);
            tr.appendChild(td(String(t.attempts)));
            tr.appendChild(td(t.detail || '—', 'detail-cell'));
            tr.appendChild(td(fmtTime(t.updated_at)));
            tb.appendChild(tr);
          });
        }
      }

      function renderSystem() {
        var ul = document.getElementById('secret-list');
        clearChildren(ul);
        (state.secrets || []).forEach(function (s) {
          var li = document.createElement('li');
          li.className = 'secret-item';
          var pair = SECRET_LABELS[s.name] || [s.name, s.note];
          var left = document.createElement('div');
          var n = document.createElement('div');
          n.className = 'secret-name';
          n.textContent = pair[0];
          var note = document.createElement('div');
          note.className = 'secret-note';
          note.textContent = pair[1];
          left.appendChild(n);
          left.appendChild(note);

          var right = document.createElement('span');
          right.className = 'pill ' + (s.configured ? 'pill-ok' : '');
          var dot = document.createElement('span');
          dot.className = 'dot' + (s.configured ? ' dot-ok' : '');
          right.appendChild(dot);
          right.appendChild(document.createTextNode(s.configured ? 'Ready' : 'Not configured'));
          li.appendChild(left);
          li.appendChild(right);
          ul.appendChild(li);
        });

        var meta = document.getElementById('readonly-meta');
        clearChildren(meta);
        var ro = (state.config && state.config.readonly) || {};
        [
          ['Bot Account', ro.botSlug ? '@' + ro.botSlug : 'Not set'],
          ['GitHub App ID', ro.appId || 'Not set'],
          ['GitHub OAuth Client ID', ro.oauthClientId || 'Not configured'],
          ['GitHub API', ro.githubApi || 'https://api.github.com']
        ].forEach(function (pair) {
          var row = document.createElement('div');
          row.className = 'meta-row';
          var k = document.createElement('span');
          k.className = 'meta-key';
          k.textContent = pair[0];
          var v = document.createElement('span');
          v.className = 'meta-val';
          v.textContent = pair[1];
          row.appendChild(k);
          row.appendChild(v);
          meta.appendChild(row);
        });
      }

      function renderAiProviders() {
        var grid = document.getElementById('ai-providers-grid');
        clearChildren(grid);
        var cfg = state.config || {};
        var eff = cfg.effective || {};
        var items = state.aiSecrets || [];

        items.forEach(function (item) {
          var card = document.createElement('div');
          card.className = 'ai-card';
          card.setAttribute('data-ai-provider', item.provider);

          var head = document.createElement('div');
          head.className = 'ai-head';
          var left = document.createElement('div');
          var name = document.createElement('div');
          name.className = 'ai-name';
          name.textContent = item.label;
          var sub = document.createElement('div');
          sub.className = 'ai-sub';
          sub.textContent = PROVIDER_SUBTITLES[item.provider] || item.note;
          left.appendChild(name);
          left.appendChild(sub);

          var statusText = 'Not configured';
          var statusKind = '';
          var dotCls = 'dot';
          if (item.overrideUnreadable) {
            statusText = 'Needs re-entry';
            statusKind = 'err';
            dotCls = 'dot dot-err';
          } else if (item.configured) {
            statusText = 'Configured';
            statusKind = 'ok';
            dotCls = 'dot dot-ok';
          }
          var badge = document.createElement('span');
          badge.className = 'pill' + (statusKind ? ' pill-' + statusKind : '');
          var d = document.createElement('span');
          d.className = dotCls;
          badge.appendChild(d);
          badge.appendChild(document.createTextNode(statusText));
          head.appendChild(left);
          head.appendChild(badge);
          card.appendChild(head);

          var keyRow = document.createElement('div');
          keyRow.className = 'ai-input-row';
          var keyInput = document.createElement('input');
          keyInput.type = 'password';
          keyInput.className = 'mono-input';
          keyInput.id = 'ai-key-' + item.provider;
          keyInput.setAttribute('data-ai-key', item.keyName);
          keyInput.setAttribute('aria-label', item.label + ' API key');
          keyInput.autocomplete = 'new-password';
          keyInput.spellcheck = false;
          keyInput.placeholder = item.configured ? '•••••••• (enter new key to replace)' : 'Paste API key…';
          keyInput.addEventListener('input', function () { setDirty(true); });
          keyRow.appendChild(keyInput);

          if (item.hasOverride) {
            var clearBtn = document.createElement('button');
            clearBtn.type = 'button';
            clearBtn.className = 'btn btn-danger btn-sm';
            clearBtn.setAttribute('data-clear-key', item.keyName);
            clearBtn.textContent = 'Remove';
            clearBtn.addEventListener('click', async function () {
              clearBtn.disabled = true;
              try {
                var keysPatch = {};
                keysPatch[item.keyName] = null;
                var data = await apiPost('/admin/api/ai-secrets', { keys: keysPatch });
                if (data.config) state.config = data.config;
                if (data.aiSecrets) state.aiSecrets = data.aiSecrets;
                delete expandedEndpoints[item.provider];
                renderAiProviders();
                showBanner('Removed saved API key for ' + item.label + '.', false);
              } catch (err) {
                showBanner(err.message, true);
              } finally {
                clearBtn.disabled = false;
              }
            });
            keyRow.appendChild(clearBtn);
          }
          card.appendChild(keyRow);

          if (item.overrideUnreadable) {
            var warn = document.createElement('div');
            warn.className = 'ai-warn';
            warn.textContent = 'Previously saved key could not be unlocked after a server secret rotation. Enter a new key or click Remove.';
            card.appendChild(warn);
          }

          var curUrl = String(eff[item.baseUrlKey] || '').trim();
          var showEndpoint = item.provider === 'compatible' || Boolean(curUrl) || Boolean(expandedEndpoints[item.provider]);

          var epWrap = document.createElement('div');
          epWrap.className = 'ai-endpoint-wrap' + (showEndpoint ? '' : ' hidden');
          var epLabel = document.createElement('label');
          epLabel.setAttribute('for', 'ai-url-' + item.provider);
          epLabel.textContent = item.provider === 'compatible' ? 'API endpoint URL' : 'Custom API endpoint (optional)';
          var epInput = document.createElement('input');
          epInput.type = 'text';
          epInput.className = 'mono-input';
          epInput.id = 'ai-url-' + item.provider;
          epInput.setAttribute('data-ai-url', item.baseUrlKey);
          epInput.placeholder = item.provider === 'compatible'
            ? 'https://ai-gateway.vercel.sh/v1'
            : (item.baseUrlPlaceholder || 'https://…').replace(/\s*\(optional\)$/i, '');
          epInput.value = curUrl;
          epInput.addEventListener('input', function () { setDirty(true); });
          epWrap.appendChild(epLabel);
          epWrap.appendChild(epInput);
          card.appendChild(epWrap);

          if (!showEndpoint) {
            var toggleEp = document.createElement('button');
            toggleEp.type = 'button';
            toggleEp.className = 'btn-link';
            toggleEp.style.alignSelf = 'flex-start';
            toggleEp.textContent = '+ Custom endpoint';
            toggleEp.addEventListener('click', function () {
              expandedEndpoints[item.provider] = true;
              epWrap.classList.remove('hidden');
              toggleEp.classList.add('hidden');
              epInput.focus();
            });
            card.appendChild(toggleEp);
          }

          grid.appendChild(card);
        });
      }

      function applyProviderForm(raw, fallbackToWorker) {
        var pf = parseProviderToForm(raw);
        originalProviderSpec = pf.base || null;
        document.getElementById('f-provider-raw').value = pf.raw || raw;
        document.getElementById('w-provider').value = pf.mode === 'worker' ? pf.provider : 'anthropic';
        document.getElementById('w-model').value = pf.mode === 'worker' ? pf.model : 'claude-sonnet-5-5';
        document.getElementById('w-concurrency').value = String(pf.mode === 'worker' ? pf.maxConcurrency : 2);
        document.getElementById('w-maxdiff').value = String(pf.mode === 'worker' ? pf.maxDiffKB : 300);
        updateModelPlaceholder('w-provider', 'w-model');

        document.getElementById('sh-offline').value = String(pf.mode === 'self-hosted' ? pf.offlineAfter : 60);

        document.getElementById('gh-repo').value = pf.mode === 'github-actions' ? pf.repo : '';
        document.getElementById('gh-workflow').value = pf.mode === 'github-actions' ? pf.workflow : 'review.yml';
        document.getElementById('gh-ref').value = pf.mode === 'github-actions' ? pf.ref : 'main';
        document.getElementById('gh-concurrency').value = String(pf.mode === 'github-actions' ? pf.maxConcurrency : 2);
        document.getElementById('gh-pool').checked = pf.mode === 'github-actions' ? pf.poolEnabled : true;
        document.getElementById('gh-pool-idle').value = String(pf.mode === 'github-actions' ? pf.poolIdle : 300);
        document.getElementById('gh-pool-min').value = String(pf.mode === 'github-actions' ? pf.poolMinIdle : 1);

        document.getElementById('c-after').value = String(pf.mode === 'cascade' ? pf.after : 180);
        document.getElementById('c-use-sh').checked = pf.mode === 'cascade' ? pf.useSh : true;
        document.getElementById('c-sh-offline').value = String(pf.mode === 'cascade' ? pf.shOffline : 60);
        document.getElementById('c-use-gh').checked = pf.mode === 'cascade' ? pf.useGh : false;
        document.getElementById('c-gh-repo').value = pf.mode === 'cascade' ? pf.ghRepo : '';
        document.getElementById('c-gh-concurrency').value = String(pf.mode === 'cascade' ? pf.ghConcurrency : 2);
        document.getElementById('c-gh-pool').checked = pf.mode === 'cascade' ? pf.ghPool : true;
        document.getElementById('c-use-w').checked = pf.mode === 'cascade' ? pf.useW : true;
        document.getElementById('c-w-provider').value = pf.mode === 'cascade' ? pf.wProvider : 'anthropic';
        document.getElementById('c-w-model').value = pf.mode === 'cascade' ? pf.wModel : 'claude-sonnet-5-5';
        updateModelPlaceholder('c-w-provider', 'c-w-model');
        selectMode(fallbackToWorker && pf.mode === 'custom' ? 'worker' : pf.mode);
      }

      function renderConfigForm() {
        var cfg = state.config || {};
        var eff = cfg.effective || {};
        selectCheck(eff.CHECK || 'info');
        document.getElementById('f-authors').value = eff.REVIEW_AUTHORS || '';
        document.getElementById('f-diagrams').checked = (eff.DIAGRAMS || 'off') === 'on';
        document.getElementById('f-branch').value = eff.DIAGRAM_BRANCH || 'pr-review-bot-assets';
        document.getElementById('f-admin-users').value = eff.ADMIN_USERS || '';
        document.getElementById('f-webhook').value = eff.NOTIFY_WEBHOOK || '';

        applyProviderForm(eff.PROVIDER || '{"type":"worker"}', false);
        syncConditionalPanels();
        providerDirty = false;
        setDirty(false);
      }

      // Tab navigation
      document.querySelectorAll('.tab').forEach(function (tab) {
        tab.addEventListener('click', function () {
          var target = tab.getAttribute('data-tab');
          document.querySelectorAll('.tab').forEach(function (t) {
            var isAct = t.getAttribute('data-tab') === target;
            t.classList.toggle('active', isAct);
            t.setAttribute('aria-selected', isAct ? 'true' : 'false');
          });
          document.querySelectorAll('.tab-panel').forEach(function (p) {
            p.classList.toggle('active', p.id === 'panel-' + target);
          });
        });
      });

      // Review strictness cards
      document.querySelectorAll('#check-choices .choice-card').forEach(function (card) {
        card.addEventListener('click', function () {
          selectCheck(card.getAttribute('data-check'));
          setDirty(true);
        });
      });

      // Execution mode cards
      document.querySelectorAll('#mode-choices .choice-card').forEach(function (card) {
        card.addEventListener('click', function () {
          var m = card.getAttribute('data-mode');
          if (m === 'cascade' && !document.getElementById('c-use-sh').checked && !document.getElementById('c-use-gh').checked && !document.getElementById('c-use-w').checked) {
            document.getElementById('c-use-sh').checked = true;
            document.getElementById('c-use-w').checked = true;
          }
          selectMode(m);
          syncConditionalPanels();
          providerDirty = true;
          setDirty(true);
        });
      });

      document.getElementById('btn-toggle-custom').addEventListener('click', function () {
        if (selectedMode === 'custom') {
          applyProviderForm(document.getElementById('f-provider-raw').value, true);
        } else {
          try {
            var built = buildProviderFromForm();
            document.getElementById('f-provider-raw').value = JSON.stringify(JSON.parse(built), null, 2);
          } catch (_) {
            document.getElementById('f-provider-raw').value = (state.config && state.config.effective && state.config.effective.PROVIDER) || '{"type":"worker"}';
          }
          selectMode('custom');
        }
        syncConditionalPanels();
        providerDirty = true;
        setDirty(true);
      });

      document.getElementById('w-provider').addEventListener('change', function () {
        updateModelPlaceholder('w-provider', 'w-model');
        providerDirty = true;
        setDirty(true);
      });
      document.getElementById('c-w-provider').addEventListener('change', function () {
        updateModelPlaceholder('c-w-provider', 'c-w-model');
        providerDirty = true;
        setDirty(true);
      });

      ['w-model', 'w-concurrency', 'w-maxdiff', 'sh-offline', 'gh-repo', 'gh-workflow', 'gh-ref', 'gh-concurrency', 'gh-pool', 'gh-pool-idle', 'gh-pool-min', 'c-after', 'c-use-sh', 'c-sh-offline', 'c-use-gh', 'c-gh-repo', 'c-gh-concurrency', 'c-gh-pool', 'c-use-w', 'c-w-model', 'f-provider-raw'].forEach(function (id) {
        var el = document.getElementById(id);
        if (!el) return;
        el.addEventListener('input', function () { syncConditionalPanels(); providerDirty = true; setDirty(true); });
        el.addEventListener('change', function () { syncConditionalPanels(); providerDirty = true; setDirty(true); });
      });

      ['f-authors', 'f-diagrams', 'f-branch', 'f-admin-users', 'f-webhook'].forEach(function (id) {
        var el = document.getElementById(id);
        if (!el) return;
        el.addEventListener('input', function () { syncConditionalPanels(); setDirty(true); });
        el.addEventListener('change', function () { syncConditionalPanels(); setDirty(true); });
      });

      async function apiPost(path, body) {
        var res = await fetch(path, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-csrf-token': CSRF },
          body: JSON.stringify(body || {})
        });
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok) throw new Error(data.error || ('Request failed (' + res.status + ')'));
        return data;
      }

      function normProvider(raw) {
        try { return JSON.stringify(JSON.parse(String(raw || ''))); } catch (_) { return String(raw || '').trim(); }
      }

      document.getElementById('settings-form').addEventListener('submit', async function (ev) {
        ev.preventDefault();
        var eff = (state.config && state.config.effective) || {};
        var patch = {};
        var vAuthors = document.getElementById('f-authors').value;
        var vDiagrams = document.getElementById('f-diagrams').checked ? 'on' : 'off';
        var vBranch = document.getElementById('f-branch').value;
        var vAdminUsers = document.getElementById('f-admin-users').value;
        var vWebhook = document.getElementById('f-webhook').value;

        if (selectedCheck !== (eff.CHECK || 'info')) patch.CHECK = selectedCheck;
        if (vAuthors.trim() !== String(eff.REVIEW_AUTHORS || '').trim()) patch.REVIEW_AUTHORS = vAuthors;
        if (vDiagrams !== (eff.DIAGRAMS || 'off')) patch.DIAGRAMS = vDiagrams;
        if (vBranch.trim() !== String(eff.DIAGRAM_BRANCH || '').trim()) patch.DIAGRAM_BRANCH = vBranch;
        if (vAdminUsers.trim() !== String(eff.ADMIN_USERS || '').trim()) patch.ADMIN_USERS = vAdminUsers;
        if (vWebhook.trim() !== String(eff.NOTIFY_WEBHOOK || '').trim()) patch.NOTIFY_WEBHOOK = vWebhook;

        if (providerDirty) {
          var builtProvider;
          try {
            builtProvider = buildProviderFromForm();
          } catch (err) {
            showBanner(err.message, true);
            return;
          }
          if (normProvider(builtProvider) !== normProvider(eff.PROVIDER)) {
            patch.PROVIDER = builtProvider;
          }
        }

        var keys = {};
        var baseUrls = {};
        document.querySelectorAll('[data-ai-key]').forEach(function (el) {
          var k = el.getAttribute('data-ai-key');
          var val = String(el.value || '').trim();
          if (k && val) keys[k] = val;
        });
        document.querySelectorAll('[data-ai-url]').forEach(function (el) {
          var k = el.getAttribute('data-ai-url');
          var val = String(el.value || '').trim();
          if (k && val !== String(eff[k] || '').trim()) baseUrls[k] = val;
        });

        var hasAiChanges = Object.keys(keys).length > 0 || Object.keys(baseUrls).length > 0;
        var hasSettingsChanges = Object.keys(patch).length > 0;
        if (!hasAiChanges && !hasSettingsChanges) {
          showBanner('No changes to save.', false);
          return;
        }

        var btn = document.getElementById('btn-save');
        btn.disabled = true;
        var aiSaved = false;
        try {
          if (hasAiChanges) {
            var aiData = await apiPost('/admin/api/ai-secrets', { keys: keys, baseUrls: baseUrls });
            if (aiData.config) state.config = aiData.config;
            if (aiData.aiSecrets) state.aiSecrets = aiData.aiSecrets;
            aiSaved = true;
          }
          if (hasSettingsChanges) {
            var cfgData = await apiPost('/admin/api/settings', patch);
            if (cfgData.config) state.config = cfgData.config;
          }
          renderConfigForm();
          renderAiProviders();
          showBanner('Settings saved and applied.', false);
        } catch (err) {
          if (aiSaved) renderAiProviders();
          showBanner(err.message, true);
        } finally {
          btn.disabled = false;
        }
      });

      document.getElementById('btn-reset').addEventListener('click', async function () {
        if (!window.confirm('Reset all settings and saved AI API keys back to server defaults?')) return;
        var btn = document.getElementById('btn-reset');
        btn.disabled = true;
        try {
          var data = await apiPost('/admin/api/reset', {});
          if (data.config) state.config = data.config;
          if (data.aiSecrets) state.aiSecrets = data.aiSecrets;
          expandedEndpoints = {};
          renderConfigForm();
          renderAiProviders();
          showBanner('All settings reset to defaults.', false);
        } catch (err) {
          showBanner(err.message, true);
        } finally {
          btn.disabled = false;
        }
      });

      document.getElementById('btn-refresh').addEventListener('click', async function () {
        var btn = document.getElementById('btn-refresh');
        btn.disabled = true;
        try {
          var res = await fetch('/admin/api/state', { cache: 'no-store' });
          if (res.status === 401) { window.location.reload(); return; }
          var data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Refresh failed');
          state = data;
          renderStatus();
          renderSystem();
          renderConfigForm();
          renderAiProviders();
          showBanner('Refreshed.', false);
        } catch (err) {
          showBanner(err.message, true);
        } finally {
          btn.disabled = false;
        }
      });

      document.getElementById('btn-reconcile').addEventListener('click', async function () {
        var btn = document.getElementById('btn-reconcile');
        btn.disabled = true;
        try {
          var data = await apiPost('/admin/api/reconcile', {});
          if (data.status) state.status = data.status;
          renderStatus();
          showBanner('Scan complete — ' + (data.created || 0) + ' review(s) queued.', false);
        } catch (err) {
          showBanner(err.message, true);
        } finally {
          btn.disabled = false;
        }
      });

      renderStatus();
      renderSystem();
      renderConfigForm();
      renderAiProviders();
    })();
  </script>
</body></html>`;
}

export interface AdminHubStub {
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
}

export async function handleAdmin(
  req: Request,
  env: WorkerEnvVars,
  hub: AdminHubStub,
  fetchFn: typeof fetch = fetch,
): Promise<Response> {
  if (String(env.ADMIN_ENABLED || '').trim().toLowerCase() === 'off') {
    return new Response('not found', { status: 404 });
  }

  const tokenSecret = adminSecret(env);
  const authSource = adminAuthSource(env);
  const effectiveAdminUsers = await fetchEffectiveAdminUsers(env, hub);
  const oauthEnabled = isGitHubOAuthEnabled(env, effectiveAdminUsers);
  if (!tokenSecret && !oauthEnabled) return new Response('not found', { status: 404 });

  const oauthPartial = isGitHubOAuthPartial(env, oauthEnabled);
  const url = new URL(req.url);
  const path = url.pathname === '/admin/' ? '/admin' : url.pathname;
  const isHttps = url.protocol === 'https:';
  const loginPage = (error?: string, status = 200, headers?: Record<string, string>): Response =>
    htmlResponse(renderLoginPage({ authSource, oauthEnabled, oauthPartial, error }), { status, headers });

  if (path === '/admin/oauth/login') {
    if (!oauthEnabled) return new Response('not found', { status: 404 });
    if (req.method !== 'GET') return new Response('method not allowed', { status: 405 });
    if (!checkSameOrigin(req, url)) return new Response('forbidden', { status: 403 });
    const dest = (req.headers.get('sec-fetch-dest') || '').toLowerCase();
    if (dest && dest !== 'document') return new Response('forbidden', { status: 403 });
    const state = randomHex(16);
    const authorizeUrl = new URL('/login/oauth/authorize', GITHUB_WEB_ORIGIN);
    authorizeUrl.searchParams.set('client_id', (env.GITHUB_OAUTH_CLIENT_ID || '').trim());
    authorizeUrl.searchParams.set('redirect_uri', `${url.origin}/admin/oauth/callback`);
    authorizeUrl.searchParams.set('state', state);
    return new Response(null, {
      status: 302,
      headers: securityHeaders({
        location: authorizeUrl.toString(),
        'set-cookie': oauthStateCookieHeader(state, isHttps, OAUTH_STATE_TTL_SEC),
      }),
    });
  }

  if (path === '/admin/oauth/callback') {
    if (!oauthEnabled) return new Response('not found', { status: 404 });
    if (req.method !== 'GET') return new Response('method not allowed', { status: 405 });

    const state = url.searchParams.get('state') || '';
    const cookieState = readCookie(req, OAUTH_STATE_COOKIE);
    if (!state || !cookieState || !safeEqual(state, cookieState)) {
      return loginPage('GitHub sign-in session expired or state mismatch. Please try again.', 400);
    }

    const clearStateCookie = oauthStateCookieHeader('', isHttps, 0);
    const ghError = url.searchParams.get('error') || '';
    if (ghError) {
      const msg = ghError === 'access_denied'
        ? 'GitHub sign-in was cancelled.'
        : 'GitHub sign-in failed. Please try again.';
      return loginPage(msg, 400, { 'set-cookie': clearStateCookie });
    }

    const code = url.searchParams.get('code') || '';
    if (!OAUTH_CODE_RE.test(code)) {
      return loginPage('Missing or malformed GitHub OAuth code.', 400, { 'set-cookie': clearStateCookie });
    }

    const clientId = (env.GITHUB_OAUTH_CLIENT_ID || '').trim();
    const clientSecret = (env.GITHUB_OAUTH_CLIENT_SECRET || '').trim();
    let tokenRes: Response;
    try {
      tokenRes = await fetchFn(`${GITHUB_WEB_ORIGIN}/login/oauth/access_token`, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          'user-agent': 'litecr',
        },
        body: JSON.stringify({
          client_id: clientId,
          client_secret: clientSecret,
          code,
          redirect_uri: `${url.origin}/admin/oauth/callback`,
        }),
      });
    } catch {
      return loginPage('Could not reach GitHub OAuth endpoint. Please try again.', 502, { 'set-cookie': clearStateCookie });
    }

    if (!tokenRes.ok) {
      return loginPage(`GitHub OAuth token exchange failed (${tokenRes.status}).`, 502, { 'set-cookie': clearStateCookie });
    }

    let tokenData: { access_token?: unknown; error?: unknown };
    try {
      tokenData = await tokenRes.json() as { access_token?: unknown; error?: unknown };
    } catch {
      return loginPage('GitHub returned malformed OAuth token response.', 502, { 'set-cookie': clearStateCookie });
    }

    if (typeof tokenData.access_token !== 'string' || !tokenData.access_token) {
      const codeErr = typeof tokenData.error === 'string' ? tokenData.error : '';
      const msg = codeErr === 'incorrect_client_credentials'
        ? 'GitHub OAuth credentials rejected. Check GITHUB_OAUTH_CLIENT_ID and GITHUB_OAUTH_CLIENT_SECRET.'
        : codeErr === 'bad_verification_code'
          ? 'GitHub sign-in code expired or was already used. Please try again.'
          : 'GitHub OAuth token exchange failed. Please try again.';
      return loginPage(msg, codeErr === 'bad_verification_code' ? 401 : 502, { 'set-cookie': clearStateCookie });
    }

    const api = (env.GITHUB_API || 'https://api.github.com').replace(/\/+$/, '');
    let userRes: Response;
    try {
      userRes = await fetchFn(`${api}/user`, {
        method: 'GET',
        headers: {
          authorization: `Bearer ${tokenData.access_token}`,
          accept: 'application/vnd.github+json',
          'user-agent': 'litecr',
          'x-github-api-version': '2022-11-28',
        },
      });
    } catch {
      return loginPage('Could not reach GitHub API to verify your account.', 502, { 'set-cookie': clearStateCookie });
    }

    if (!userRes.ok) {
      return loginPage(`GitHub user lookup failed (${userRes.status}).`, 502, { 'set-cookie': clearStateCookie });
    }

    let userData: { login?: unknown };
    try {
      userData = await userRes.json() as { login?: unknown };
    } catch {
      return loginPage('GitHub returned malformed user profile.', 502, { 'set-cookie': clearStateCookie });
    }

    const rawLogin = typeof userData.login === 'string' ? userData.login.trim() : '';
    const normLogin = rawLogin.toLowerCase();
    if (!normLogin || !GITHUB_LOGIN_RE.test(normLogin)) {
      return loginPage('GitHub returned an invalid user login.', 502, { 'set-cookie': clearStateCookie });
    }

    if (!effectiveAdminUsers.includes(normLogin)) {
      return loginPage(
        `GitHub account @${rawLogin} is not authorized. Add it to ADMIN_USERS in your Worker config or /admin Runtime Settings.`,
        403,
        { 'set-cookie': clearStateCookie },
      );
    }

    const oauthSession = await createOAuthSessionCookieValue(clientSecret, normLogin);
    const headers = new Headers(securityHeaders({ location: '/admin' }));
    headers.append('set-cookie', clearStateCookie);
    headers.append('set-cookie', sessionCookieHeader(oauthSession.value, isHttps, SESSION_TTL_SEC));
    return new Response(null, { status: 303, headers });
  }

  if (path === '/admin/login') {
    if (req.method !== 'POST') return new Response('method not allowed', { status: 405 });
    if (!tokenSecret) {
      return loginPage('Token sign-in is not configured; use Sign in with GitHub.', 403);
    }
    if (!checkSameOrigin(req, url)) {
      return loginPage('Cross-origin sign-in is not allowed.', 403);
    }
    let form: FormData;
    try {
      form = await req.formData();
    } catch {
      return loginPage('Invalid form submission.', 400);
    }
    const token = String(form.get('token') ?? '').trim();
    if (!safeEqual(token, tokenSecret)) {
      return loginPage('Invalid token.', 401);
    }
    const session = await createSessionCookieValue(tokenSecret);
    return new Response(null, {
      status: 303,
      headers: securityHeaders({
        location: '/admin',
        'set-cookie': sessionCookieHeader(session.value, isHttps, SESSION_TTL_SEC),
      }),
    });
  }

  const session = await resolveAdminSession(req, env, effectiveAdminUsers);

  if (path === '/admin/logout') {
    if (req.method !== 'POST') return new Response('method not allowed', { status: 405 });
    if (!checkSameOrigin(req, url)) return new Response('forbidden', { status: 403 });
    if (session) {
      let submitted = '';
      try {
        const form = await req.formData();
        submitted = String(form.get('csrf') ?? '');
      } catch {}
      const expected = await deriveCsrfToken(session.signingKey, session.nonce);
      if (!safeEqual(submitted, expected)) return new Response('invalid csrf token', { status: 403 });
    }
    return new Response(null, {
      status: 303,
      headers: securityHeaders({
        location: '/admin',
        'set-cookie': sessionCookieHeader('', isHttps, 0),
      }),
    });
  }

  if (path === '/admin') {
    if (req.method !== 'GET') return new Response('method not allowed', { status: 405 });
    if (!session) {
      return loginPage();
    }
    const hubRes = await hub.fetch('https://hub/admin/state', { method: 'GET' });
    if (!hubRes.ok) {
      return loginPage(`Hub state error (${hubRes.status}). Check Worker configuration.`, 502);
    }
    const hubState = await hubRes.json() as AdminHubState;
    const aiSecrets = Array.isArray(hubState.aiSecrets) ? hubState.aiSecrets : aiSecretStatus(env, {});
    const csrf = await deriveCsrfToken(session.signingKey, session.nonce);
    const cspNonce = randomHex(16);
    return htmlResponse(
      renderDashboardPage({
        state: hubState,
        secrets: secretStatus(env),
        aiSecrets,
        authSource,
        authLabel: session.label,
        authUser: session.login,
        csrf,
      }, cspNonce),
      { cspNonce },
    );
  }

  if (path === '/admin/api/state') {
    if (req.method !== 'GET') return jsonResponse({ error: 'method not allowed' }, 405);
    if (!session) return jsonResponse({ error: 'unauthorized' }, 401);
    const hubRes = await hub.fetch('https://hub/admin/state', { method: 'GET' });
    if (!hubRes.ok) return jsonResponse({ error: `hub returned ${hubRes.status}` }, 502);
    const hubState = await hubRes.json() as AdminHubState;
    const aiSecrets = Array.isArray(hubState.aiSecrets) ? hubState.aiSecrets : aiSecretStatus(env, {});
    return jsonResponse({
      status: hubState.status,
      config: hubState.config,
      secrets: secretStatus(env),
      aiSecrets,
      authSource,
      authLabel: session.label,
      authUser: session.login,
    });
  }

  if (
    path === '/admin/api/settings' ||
    path === '/admin/api/ai-secrets' ||
    path === '/admin/api/reset' ||
    path === '/admin/api/reconcile'
  ) {
    if (req.method !== 'POST') return jsonResponse({ error: 'method not allowed' }, 405);
    if (!checkSameOrigin(req, url)) return jsonResponse({ error: 'cross-origin request blocked' }, 403);
    if (!session) return jsonResponse({ error: 'unauthorized' }, 401);
    const expectedCsrf = await deriveCsrfToken(session.signingKey, session.nonce);
    const headerCsrf = req.headers.get('x-csrf-token') || '';
    let bodyObj: Record<string, unknown> = {};
    if (path === '/admin/api/settings' || path === '/admin/api/ai-secrets') {
      try {
        const parsed = await req.json();
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return jsonResponse({ error: 'Request body must be a JSON object' }, 400);
        }
        bodyObj = parsed as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: 'Invalid JSON body' }, 400);
      }
    }
    const csrf = headerCsrf || (typeof bodyObj.csrf === 'string' ? bodyObj.csrf : '');
    if (!safeEqual(csrf, expectedCsrf)) return jsonResponse({ error: 'invalid csrf token' }, 403);

    if (path === '/admin/api/reconcile') {
      const recRes = await hub.fetch('https://hub/reconcile', { method: 'POST' });
      if (!recRes.ok) return jsonResponse({ error: `reconcile failed (${recRes.status})` }, 502);
      const recData = await recRes.json() as { created?: number };
      const stRes = await hub.fetch('https://hub/admin/state', { method: 'GET' });
      const hubState = stRes.ok ? (await stRes.json() as AdminHubState) : null;
      return jsonResponse({
        created: recData.created ?? 0,
        ...(hubState ? { status: hubState.status } : {}),
      });
    }

    if (path === '/admin/api/ai-secrets') {
      const hubRes = await hub.fetch('https://hub/admin/ai-secrets', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...(bodyObj.keys !== undefined ? { keys: bodyObj.keys } : {}),
          ...(bodyObj.baseUrls !== undefined ? { baseUrls: bodyObj.baseUrls } : {}),
        }),
      });
      const text = await hubRes.text();
      return new Response(text, {
        status: hubRes.status,
        headers: securityHeaders({ 'content-type': 'application/json; charset=utf-8' }),
      });
    }

    const actorLogin = session.auth === 'github' ? session.login : null;
    const hubPayload = path === '/admin/api/reset'
      ? { reset: true, actorLogin }
      : { patch: bodyObj, actorLogin };
    const hubRes = await hub.fetch('https://hub/admin/settings', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(hubPayload),
    });
    const text = await hubRes.text();
    return new Response(text, {
      status: hubRes.status,
      headers: securityHeaders({ 'content-type': 'application/json; charset=utf-8' }),
    });
  }

  return new Response('not found', { status: 404 });
}
