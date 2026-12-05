import { parseDiagramFlag, validateDiagramBranch, DEFAULT_DIAGRAM_BRANCH } from '../../core/diagram-shared.ts';

export interface WorkerEnvVars {
  BOT_SLUG?: string;
  CHECK?: string;
  CHECKS?: string;
  CHECK_MODE?: string;
  DIAGRAMS?: string;
  DIAGRAM_BRANCH?: string;
  REVIEW_AUTHORS?: string;
  GITHUB_API?: string;
  PROVIDER?: string;
  GITHUB_APP_ID?: string;
  GITHUB_APP_PRIVATE_KEY?: string;
  GITHUB_WEBHOOK_SECRET?: string;
  RUNNER_TOKEN?: string;
  ADMIN_TOKEN?: string;
  ADMIN_USERS?: string;
  ADMIN_ENABLED?: string;
  ADMIN_ENCRYPTION_KEY?: string;
  GITHUB_OAUTH_CLIENT_ID?: string;
  GITHUB_OAUTH_CLIENT_SECRET?: string;
  SETUP_ENABLED?: string;
  NOTIFY_WEBHOOK?: string;
  ANTHROPIC_API_KEY?: string;
  ANTHROPIC_BASE_URL?: string;
  GOOGLE_GENERATIVE_AI_API_KEY?: string;
  GOOGLE_BASE_URL?: string;
  OPENAI_API_KEY?: string;
  OPENAI_BASE_URL?: string;
  MODEL_API_KEY?: string;
  MODEL_BASE_URL?: string;
}

const enc = new TextEncoder();

type TimingSafeSubtle = typeof crypto.subtle & {
  timingSafeEqual?: (a: ArrayBufferView | ArrayBuffer, b: ArrayBufferView | ArrayBuffer) => boolean;
};

export function safeEqual(a: unknown, b: unknown): boolean {
  const x = enc.encode(String(a));
  const y = enc.encode(String(b));
  if (x.length !== y.length || !x.length) return false;
  const subtle = crypto.subtle as TimingSafeSubtle;
  if (typeof subtle.timingSafeEqual === 'function') return subtle.timingSafeEqual(x, y);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i]! ^ y[i]!;
  return diff === 0;
}

export async function hmacHex(secret: string, body: string | ArrayBuffer | Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const data = typeof body === 'string' ? enc.encode(body) : body;
  const sig = await crypto.subtle.sign('HMAC', key, data as ArrayBuffer | Uint8Array<ArrayBuffer>);
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

const list = (v: unknown): string[] => String(v || '').split(',').map(s => s.trim()).filter(Boolean);
const logins = (v: unknown): string[] => list(v).map(s => s.toLowerCase()); // GitHub logins are case-insensitive

// CHECK: how much the bot's verdict counts.
//   off    no Check; reviews are comments
//   info   (default) a Check that is a success only for "No issues found", otherwise neutral
//   strict the Check fails on blocking findings (make it required in a ruleset to block merging)
//   full   strict, and reviews carry the verdict: REQUEST_CHANGES on blocking findings, APPROVE when clean
// The older CHECKS=off / CHECK_MODE=strict still work.
export const CHECK_LEVELS = ['off', 'info', 'strict', 'full'] as const;
export type CheckLevel = (typeof CHECK_LEVELS)[number];

function isCheckLevel(v: string): v is CheckLevel {
  return (CHECK_LEVELS as readonly string[]).includes(v);
}

export function checkLevel(env: WorkerEnvVars): CheckLevel {
  const v = String(env.CHECK || '').toLowerCase();
  if (isCheckLevel(v)) return v;
  if (v) throw new Error(`CHECK must be one of ${CHECK_LEVELS.join(', ')}`);
  if (env.CHECKS === 'off') return 'off';
  return env.CHECK_MODE === 'strict' ? 'strict' : 'info';
}

export const AI_SECRET_KEYS = [
  'ANTHROPIC_API_KEY',
  'OPENAI_API_KEY',
  'GOOGLE_GENERATIVE_AI_API_KEY',
  'MODEL_API_KEY',
] as const;
export type AiSecretKey = (typeof AI_SECRET_KEYS)[number];

export const AI_BASE_URL_KEYS = [
  'ANTHROPIC_BASE_URL',
  'OPENAI_BASE_URL',
  'GOOGLE_BASE_URL',
  'MODEL_BASE_URL',
] as const;
export type AiBaseUrlKey = (typeof AI_BASE_URL_KEYS)[number];

export interface WorkerSettings {
  bot: string;
  command: string;
  authors: string[];
  adminUsers: string[];
  api: string;
  provider: string;
  appId: string;
  check: CheckLevel;
  diagrams: boolean;
  diagramBranch: string;
  notifyWebhook: string;
}

export interface RuntimeSettingsOverrides {
  CHECK?: CheckLevel;
  REVIEW_AUTHORS?: string;
  ADMIN_USERS?: string;
  DIAGRAMS?: 'on' | 'off';
  DIAGRAM_BRANCH?: string;
  PROVIDER?: string;
  NOTIFY_WEBHOOK?: string;
  ANTHROPIC_BASE_URL?: string;
  OPENAI_BASE_URL?: string;
  GOOGLE_BASE_URL?: string;
  MODEL_BASE_URL?: string;
}

export interface EffectiveAdminSettings {
  CHECK: CheckLevel;
  REVIEW_AUTHORS: string;
  ADMIN_USERS: string;
  DIAGRAMS: 'on' | 'off';
  DIAGRAM_BRANCH: string;
  PROVIDER: string;
  NOTIFY_WEBHOOK: string;
  ANTHROPIC_BASE_URL: string;
  OPENAI_BASE_URL: string;
  GOOGLE_BASE_URL: string;
  MODEL_BASE_URL: string;
}

export const OVERRIDE_KEYS = [
  'CHECK',
  'REVIEW_AUTHORS',
  'ADMIN_USERS',
  'DIAGRAMS',
  'DIAGRAM_BRANCH',
  'PROVIDER',
  'NOTIFY_WEBHOOK',
  'ANTHROPIC_BASE_URL',
  'OPENAI_BASE_URL',
  'GOOGLE_BASE_URL',
  'MODEL_BASE_URL',
] as const;

const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?$/;
const ADMIN_LOGIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const WORKFLOW_RE = /^[A-Za-z0-9._-]{1,128}$/;
const REF_RE = /^[A-Za-z0-9._/-]{1,128}$/;

export function parseAdminUserLogins(raw: unknown): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of list(raw)) {
    const lower = item.toLowerCase();
    if (!ADMIN_LOGIN_RE.test(lower) || seen.has(lower)) continue;
    seen.add(lower);
    out.push(lower);
  }
  return out;
}

export function validateAdminUsers(raw: unknown): string {
  const items = list(raw);
  if (items.length > 100) throw new Error('ADMIN_USERS supports at most 100 logins');
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const lower = item.toLowerCase();
    if (!ADMIN_LOGIN_RE.test(lower)) {
      throw new Error(`Invalid GitHub login in ADMIN_USERS: "${item}" (only standard GitHub user logins are allowed)`);
    }
    if (!seen.has(lower)) {
      seen.add(lower);
      out.push(lower);
    }
  }
  return out.join(', ');
}

export function validateReviewAuthors(raw: unknown): string {
  const items = list(raw);
  if (items.length > 100) throw new Error('REVIEW_AUTHORS supports at most 100 logins');
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    if (!LOGIN_RE.test(item)) {
      throw new Error(`Invalid GitHub login in REVIEW_AUTHORS: "${item}"`);
    }
    const lower = item.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      out.push(lower);
    }
  }
  return out.join(', ');
}

function isBlockedWebhookHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h.includes(':') && (h === '::1' || h === '::' || h.startsWith('::ffff:') || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd'))) return true;
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function validateHttpsEndpoint(field: string, raw: unknown): string {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return '';
  if (trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error(`${field} must be a valid HTTPS URL (max 2048 chars)`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${field} must be a valid HTTPS URL`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${field} must use https://`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${field} must not embed credentials in the URL`);
  }
  if (!parsed.hostname || isBlockedWebhookHost(parsed.hostname)) {
    throw new Error(`${field} cannot target localhost or private/link-local addresses`);
  }
  return trimmed;
}

export function validateNotifyWebhook(raw: unknown): string {
  return validateHttpsEndpoint('NOTIFY_WEBHOOK', raw);
}

export function validateAiBaseUrl(field: AiBaseUrlKey, raw: unknown): string {
  return validateHttpsEndpoint(field, raw);
}

export function validateAiSecretValue(field: AiSecretKey, raw: unknown): string {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) throw new Error(`${field} cannot be empty`);
  if (trimmed.length > 4096 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error(`${field} must be 1–4096 printable characters with no control characters`);
  }
  return trimmed;
}

function assertFiniteRange(value: unknown, field: string, min: number, max: number): void {
  if (value === undefined) return;
  const n = Number(value);
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new Error(`${field} must be a number between ${min} and ${max}`);
  }
}

function validateProviderNode(node: unknown, depth: number): void {
  if (depth > 8) throw new Error('PROVIDER nesting depth exceeds maximum (8)');
  if (!node || typeof node !== 'object' || Array.isArray(node)) {
    throw new Error('PROVIDER must be a JSON object');
  }
  const spec = node as Record<string, unknown>;
  const type = spec.type;
  if (typeof type !== 'string') throw new Error('PROVIDER node is missing string "type"');

  if (spec.visibility !== undefined && spec.visibility !== null && spec.visibility !== '') {
    if (spec.visibility !== 'public' && spec.visibility !== 'private') {
      throw new Error(`Invalid provider visibility "${String(spec.visibility)}" (expected "public" or "private")`);
    }
  }

  switch (type) {
    case 'worker':
      if (spec.model !== undefined) {
        if (typeof spec.model !== 'string' || !spec.model.trim() || spec.model.length > 128) {
          throw new Error('worker provider "model" must be a non-empty string (max 128 chars)');
        }
      }
      assertFiniteRange(spec.maxConcurrency, 'worker.maxConcurrency', 1, 16);
      assertFiniteRange(spec.maxDiffKB, 'worker.maxDiffKB', 1, 2048);
      break;
    case 'self-hosted':
      assertFiniteRange(spec.offlineAfter, 'self-hosted.offlineAfter', 0, 86400);
      break;
    case 'github-actions':
      if (typeof spec.repo !== 'string' || !REPO_RE.test(spec.repo) || spec.repo.includes('..')) {
        throw new Error('github-actions provider requires "repo" in "owner/name" format');
      }
      if (spec.workflow !== undefined) {
        if (typeof spec.workflow !== 'string' || !WORKFLOW_RE.test(spec.workflow) || spec.workflow.includes('..')) {
          throw new Error('github-actions provider "workflow" must be a safe filename');
        }
      }
      if (spec.ref !== undefined) {
        if (typeof spec.ref !== 'string' || !REF_RE.test(spec.ref) || spec.ref.includes('..')) {
          throw new Error('github-actions provider "ref" must be a valid git ref');
        }
      }
      assertFiniteRange(spec.maxConcurrency, 'github-actions.maxConcurrency', 1, 32);
      if (spec.pool !== undefined && spec.pool !== false && spec.pool !== true) {
        if (!spec.pool || typeof spec.pool !== 'object' || Array.isArray(spec.pool)) {
          throw new Error('github-actions "pool" must be a boolean or object');
        }
        const pool = spec.pool as Record<string, unknown>;
        assertFiniteRange(pool.idleTimeoutSec, 'pool.idleTimeoutSec', 0, 3600);
        assertFiniteRange(pool.maxRuntimeSec, 'pool.maxRuntimeSec', 60, 3000);
        assertFiniteRange(pool.minIdle, 'pool.minIdle', 0, 32);
        assertFiniteRange(pool.startupTimeoutSec, 'pool.startupTimeoutSec', 30, 1800);
      }
      break;
    case 'cascade':
      assertFiniteRange(spec.after, 'cascade.after', 0, 86400);
      if (!Array.isArray(spec.providers) || spec.providers.length === 0 || spec.providers.length > 16) {
        throw new Error('cascade provider requires "providers" with 1 to 16 entries');
      }
      for (const child of spec.providers) validateProviderNode(child, depth + 1);
      break;
    default:
      throw new Error(`Unknown provider type "${type}"`);
  }
}

export function validateProviderJson(raw: unknown): string {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) throw new Error('PROVIDER cannot be empty');
  if (trimmed.length > 16384) throw new Error('PROVIDER JSON exceeds maximum size (16 KB)');
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`PROVIDER is not valid JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  validateProviderNode(parsed, 0);
  return JSON.stringify(parsed);
}

function normalizeProviderForCompare(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw));
  } catch {
    return raw.trim();
  }
}

export function envDefaultsSnapshot(env: WorkerEnvVars): EffectiveAdminSettings {
  let check: CheckLevel = 'info';
  try { check = checkLevel(env); } catch {}
  let diagrams = false;
  try { diagrams = parseDiagramFlag(env.DIAGRAMS); } catch {}
  let diagramBranch = DEFAULT_DIAGRAM_BRANCH;
  try { diagramBranch = validateDiagramBranch(env.DIAGRAM_BRANCH || DEFAULT_DIAGRAM_BRANCH); } catch {}
  return {
    CHECK: check,
    REVIEW_AUTHORS: logins(env.REVIEW_AUTHORS).join(', '),
    ADMIN_USERS: parseAdminUserLogins(env.ADMIN_USERS).join(', '),
    DIAGRAMS: diagrams ? 'on' : 'off',
    DIAGRAM_BRANCH: diagramBranch,
    PROVIDER: normalizeProviderForCompare(env.PROVIDER || '{"type":"worker"}'),
    NOTIFY_WEBHOOK: String(env.NOTIFY_WEBHOOK || '').trim(),
    ANTHROPIC_BASE_URL: String(env.ANTHROPIC_BASE_URL || '').trim(),
    OPENAI_BASE_URL: String(env.OPENAI_BASE_URL || '').trim(),
    GOOGLE_BASE_URL: String(env.GOOGLE_BASE_URL || '').trim(),
    MODEL_BASE_URL: String(env.MODEL_BASE_URL || '').trim(),
  };
}

/** Safely parses persisted DO overrides, ignoring invalid or unknown entries so startup never crashes. */
export function sanitizeStoredOverrides(raw: unknown): RuntimeSettingsOverrides {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const obj = raw as Record<string, unknown>;
  const out: RuntimeSettingsOverrides = {};
  if (typeof obj.CHECK === 'string' && isCheckLevel(obj.CHECK.toLowerCase())) {
    out.CHECK = obj.CHECK.toLowerCase() as CheckLevel;
  }
  if (typeof obj.REVIEW_AUTHORS === 'string') {
    try { out.REVIEW_AUTHORS = validateReviewAuthors(obj.REVIEW_AUTHORS); } catch {}
  }
  if (typeof obj.ADMIN_USERS === 'string') {
    try { out.ADMIN_USERS = validateAdminUsers(obj.ADMIN_USERS); } catch {}
  }
  if (obj.DIAGRAMS === 'on' || obj.DIAGRAMS === 'off') {
    out.DIAGRAMS = obj.DIAGRAMS;
  }
  if (typeof obj.DIAGRAM_BRANCH === 'string') {
    try { out.DIAGRAM_BRANCH = validateDiagramBranch(obj.DIAGRAM_BRANCH); } catch {}
  }
  if (typeof obj.PROVIDER === 'string') {
    try { out.PROVIDER = validateProviderJson(obj.PROVIDER); } catch {}
  }
  if (typeof obj.NOTIFY_WEBHOOK === 'string') {
    try { out.NOTIFY_WEBHOOK = validateNotifyWebhook(obj.NOTIFY_WEBHOOK); } catch {}
  }
  for (const key of AI_BASE_URL_KEYS) {
    if (typeof obj[key] === 'string') {
      try { out[key] = validateAiBaseUrl(key, obj[key]); } catch {}
    }
  }
  return out;
}

/**
 * Validates an admin settings update and merges it with existing overrides.
 * Fields equal to the normalized env default (or explicitly null) are dropped from overrides
 * so future wrangler.jsonc env updates continue to apply to untouched keys.
 */
export function mergeValidatedOverrides(
  current: RuntimeSettingsOverrides,
  patch: Record<string, unknown>,
  env: WorkerEnvVars,
): RuntimeSettingsOverrides {
  const defaults = envDefaultsSnapshot(env);
  const next: RuntimeSettingsOverrides = { ...current };

  if ('CHECK' in patch) {
    if (patch.CHECK === null) delete next.CHECK;
    else {
      const v = String(patch.CHECK ?? '').trim().toLowerCase();
      if (v === defaults.CHECK) delete next.CHECK;
      else {
        if (!isCheckLevel(v)) throw new Error(`CHECK must be one of ${CHECK_LEVELS.join(', ')}`);
        next.CHECK = v;
      }
    }
  }

  if ('REVIEW_AUTHORS' in patch) {
    if (patch.REVIEW_AUTHORS === null) delete next.REVIEW_AUTHORS;
    else {
      const rawNorm = logins(patch.REVIEW_AUTHORS).join(', ');
      if (rawNorm === defaults.REVIEW_AUTHORS) delete next.REVIEW_AUTHORS;
      else {
        const v = validateReviewAuthors(patch.REVIEW_AUTHORS);
        if (v === defaults.REVIEW_AUTHORS) delete next.REVIEW_AUTHORS;
        else next.REVIEW_AUTHORS = v;
      }
    }
  }

  if ('ADMIN_USERS' in patch) {
    if (patch.ADMIN_USERS === null) delete next.ADMIN_USERS;
    else {
      const rawItems = list(patch.ADMIN_USERS);
      const rawNorm = rawItems.map(s => s.toLowerCase()).join(', ');
      if (rawNorm === defaults.ADMIN_USERS && rawItems.every(s => ADMIN_LOGIN_RE.test(s.toLowerCase()))) {
        delete next.ADMIN_USERS;
      } else {
        const v = validateAdminUsers(patch.ADMIN_USERS);
        if (v === defaults.ADMIN_USERS) delete next.ADMIN_USERS;
        else next.ADMIN_USERS = v;
      }
    }
  }

  if ('DIAGRAMS' in patch) {
    if (patch.DIAGRAMS === null) delete next.DIAGRAMS;
    else {
      const v = String(patch.DIAGRAMS ?? '').trim().toLowerCase();
      if (v === defaults.DIAGRAMS) delete next.DIAGRAMS;
      else {
        if (v !== 'on' && v !== 'off') throw new Error('DIAGRAMS must be "on" or "off"');
        next.DIAGRAMS = v;
      }
    }
  }

  if ('DIAGRAM_BRANCH' in patch) {
    if (patch.DIAGRAM_BRANCH === null) delete next.DIAGRAM_BRANCH;
    else {
      const trimmed = String(patch.DIAGRAM_BRANCH ?? '').trim() || DEFAULT_DIAGRAM_BRANCH;
      if (trimmed === defaults.DIAGRAM_BRANCH) delete next.DIAGRAM_BRANCH;
      else {
        const v = validateDiagramBranch(trimmed);
        if (v === defaults.DIAGRAM_BRANCH) delete next.DIAGRAM_BRANCH;
        else next.DIAGRAM_BRANCH = v;
      }
    }
  }

  if ('PROVIDER' in patch) {
    if (patch.PROVIDER === null) delete next.PROVIDER;
    else {
      const rawNorm = normalizeProviderForCompare(String(patch.PROVIDER ?? ''));
      if (rawNorm === defaults.PROVIDER) delete next.PROVIDER;
      else {
        const v = validateProviderJson(patch.PROVIDER);
        if (v === defaults.PROVIDER) delete next.PROVIDER;
        else next.PROVIDER = v;
      }
    }
  }

  if ('NOTIFY_WEBHOOK' in patch) {
    if (patch.NOTIFY_WEBHOOK === null) delete next.NOTIFY_WEBHOOK;
    else {
      const trimmed = String(patch.NOTIFY_WEBHOOK ?? '').trim();
      if (trimmed === defaults.NOTIFY_WEBHOOK) delete next.NOTIFY_WEBHOOK;
      else {
        const v = validateNotifyWebhook(trimmed);
        if (v === defaults.NOTIFY_WEBHOOK) delete next.NOTIFY_WEBHOOK;
        else next.NOTIFY_WEBHOOK = v;
      }
    }
  }

  for (const key of AI_BASE_URL_KEYS) {
    if (!(key in patch)) continue;
    if (patch[key] === null) delete next[key];
    else {
      const trimmed = String(patch[key] ?? '').trim();
      if (trimmed === defaults[key]) delete next[key];
      else {
        const v = validateAiBaseUrl(key, trimmed);
        if (v === defaults[key]) delete next[key];
        else next[key] = v;
      }
    }
  }

  return next;
}

export function settings(env: WorkerEnvVars, overrides?: RuntimeSettingsOverrides): WorkerSettings {
  const eff: WorkerEnvVars = overrides ? { ...env, ...overrides } : env;
  if (!eff.BOT_SLUG) throw new Error('BOT_SLUG is not set');
  const diagrams = parseDiagramFlag(eff.DIAGRAMS);
  const diagramBranch = validateDiagramBranch(eff.DIAGRAM_BRANCH || DEFAULT_DIAGRAM_BRANCH);
  return {
    bot: eff.BOT_SLUG,
    command: `@${eff.BOT_SLUG} review`,
    authors: logins(eff.REVIEW_AUTHORS),
    adminUsers: parseAdminUserLogins(eff.ADMIN_USERS),
    api: eff.GITHUB_API || 'https://api.github.com',
    provider: eff.PROVIDER || '{"type":"worker"}',
    appId: String(eff.GITHUB_APP_ID || ''),
    check: checkLevel(eff),
    diagrams,
    diagramBranch,
    notifyWebhook: String(eff.NOTIFY_WEBHOOK || '').trim(),
  };
}

/** REVIEW_AUTHORS (lower-cased) against a GraphQL login, which drops a bot's "[bot]" suffix. */
export function graphqlAuthorAllowed(authors: readonly string[], login: string | undefined | null): boolean {
  const l = String(login || '').toLowerCase();
  return authors.some(a => a.replace(/\[bot\]$/, '') === l);
}

// How long reconciliation waits before re-opening a finished task: done/skipped wait 6 h;
// a failed task gets one quick reopen after 30 min, then backs off to 6 h and 24 h.
const FAILED_REOPEN_S = [30 * 60, 6 * 3600, 24 * 3600] as const;
export function reopenWaitMs(state: string, reopens = 0): number {
  if (state !== 'failed') return 6 * 3600 * 1000;
  return FAILED_REOPEN_S[Math.min(Math.max(0, reopens | 0), FAILED_REOPEN_S.length - 1)]! * 1000;
}
