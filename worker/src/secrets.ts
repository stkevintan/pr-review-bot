// Write-only encrypted storage for AI provider API keys inside Durable Object SQLite.
// Keys are encrypted at rest with AES-256-GCM using a per-key-name key derived via HKDF-SHA256
// from a Worker root secret, with AAD binding version + key-id + secret name.
// Plaintext API keys are never returned to the browser or exposed in /admin/api/state.
import {
  AI_SECRET_KEYS,
  type AiBaseUrlKey,
  type AiSecretKey,
  type RuntimeSettingsOverrides,
  type WorkerEnvVars,
} from './util.ts';
import { extractModelEnv, type ModelEnv } from './llm.ts';

const enc = new TextEncoder();
const dec = new TextDecoder();
const HKDF_SALT = enc.encode('litecr-ai-secrets-salt-v1');

export type AiProviderId = 'anthropic' | 'openai' | 'google' | 'compatible';

export interface AiProviderSpec {
  id: AiProviderId;
  label: string;
  modelPrefix: string;
  keyName: AiSecretKey;
  baseUrlKey: AiBaseUrlKey;
  baseUrlPlaceholder: string;
  note: string;
}

export const AI_PROVIDER_SPECS: readonly AiProviderSpec[] = [
  {
    id: 'anthropic',
    label: 'Anthropic',
    modelPrefix: 'anthropic:*',
    keyName: 'ANTHROPIC_API_KEY',
    baseUrlKey: 'ANTHROPIC_BASE_URL',
    baseUrlPlaceholder: 'https://api.anthropic.com (optional)',
    note: 'Claude models via @ai-sdk/anthropic',
  },
  {
    id: 'openai',
    label: 'OpenAI',
    modelPrefix: 'openai:*',
    keyName: 'OPENAI_API_KEY',
    baseUrlKey: 'OPENAI_BASE_URL',
    baseUrlPlaceholder: 'https://api.openai.com/v1 (optional)',
    note: 'GPT / o-series models via @ai-sdk/openai',
  },
  {
    id: 'google',
    label: 'Google Gemini',
    modelPrefix: 'google:*',
    keyName: 'GOOGLE_GENERATIVE_AI_API_KEY',
    baseUrlKey: 'GOOGLE_BASE_URL',
    baseUrlPlaceholder: 'https://generativelanguage.googleapis.com/v1beta (optional)',
    note: 'Gemini models via @ai-sdk/google',
  },
  {
    id: 'compatible',
    label: 'OpenAI-Compatible',
    modelPrefix: 'compatible:*',
    keyName: 'MODEL_API_KEY',
    baseUrlKey: 'MODEL_BASE_URL',
    baseUrlPlaceholder: 'https://ai-gateway.vercel.sh/v1 or OpenRouter / LiteLLM',
    note: 'OpenRouter, Vercel AI Gateway, Cloudflare AI Gateway, vLLM (@ai-sdk/openai-compatible)',
  },
] as const;

export type MasterKeyId = 'enc' | 'app' | 'wh' | 'adm' | 'run' | 'oauth';

const MASTER_KEY_SOURCES: ReadonlyArray<readonly [MasterKeyId, (env: WorkerEnvVars) => string | undefined]> = [
  ['enc', e => e.ADMIN_ENCRYPTION_KEY],
  ['app', e => e.GITHUB_APP_PRIVATE_KEY],
  ['wh', e => e.GITHUB_WEBHOOK_SECRET],
  ['adm', e => e.ADMIN_TOKEN],
  ['run', e => e.RUNNER_TOKEN],
  ['oauth', e => e.GITHUB_OAUTH_CLIENT_SECRET],
];

export interface EncryptedSecretEnvelope {
  v: 1;
  kid: MasterKeyId;
  iv: string;
  ct: string;
}

export type EncryptedAiSecretsMap = Partial<Record<AiSecretKey, EncryptedSecretEnvelope>>;

export interface AiSecretStatusItem {
  provider: AiProviderId;
  label: string;
  modelPrefix: string;
  keyName: AiSecretKey;
  baseUrlKey: AiBaseUrlKey;
  baseUrlPlaceholder: string;
  note: string;
  configured: boolean;
  source: 'override' | 'env' | 'none';
  envConfigured: boolean;
  hasOverride: boolean;
  overrideUnreadable: boolean;
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array<ArrayBuffer> | null {
  try {
    const bin = atob(b64);
    const buf = new ArrayBuffer(bin.length);
    const out = new Uint8Array(buf);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function pickMasterKey(env: WorkerEnvVars): { kid: MasterKeyId; material: string } | null {
  for (const [kid, getter] of MASTER_KEY_SOURCES) {
    const val = (getter(env) || '').trim();
    if (val) return { kid, material: val };
  }
  return null;
}

function masterKeyById(env: WorkerEnvVars, kid: MasterKeyId): string | null {
  for (const [id, getter] of MASTER_KEY_SOURCES) {
    if (id !== kid) continue;
    const val = (getter(env) || '').trim();
    return val || null;
  }
  return null;
}

function isMasterKeyId(v: unknown): v is MasterKeyId {
  return MASTER_KEY_SOURCES.some(([id]) => id === v);
}

async function deriveAesKey(material: string, keyName: AiSecretKey, usage: 'encrypt' | 'decrypt') {
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(material), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: HKDF_SALT,
      info: enc.encode(`litecr-ai-secret-v1:${keyName}`),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

export async function encryptAiSecret(
  env: WorkerEnvVars,
  keyName: AiSecretKey,
  plaintext: string,
): Promise<EncryptedSecretEnvelope> {
  const master = pickMasterKey(env);
  if (!master) {
    throw new Error('Cannot encrypt AI provider key: no Worker root secret is configured.');
  }
  const aesKey = await deriveAesKey(master.material, keyName, 'encrypt');
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(iv);
  const additionalData = enc.encode(`v1:${master.kid}:${keyName}`);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData },
    aesKey,
    enc.encode(plaintext),
  );
  return {
    v: 1,
    kid: master.kid,
    iv: toBase64(iv),
    ct: toBase64(new Uint8Array(ct)),
  };
}

export async function decryptAiSecret(
  env: WorkerEnvVars,
  keyName: AiSecretKey,
  envelope: EncryptedSecretEnvelope,
): Promise<string | null> {
  if (!envelope || envelope.v !== 1 || !isMasterKeyId(envelope.kid)) return null;
  const material = masterKeyById(env, envelope.kid);
  if (!material) return null;
  const iv = fromBase64(envelope.iv);
  const ct = fromBase64(envelope.ct);
  if (!iv || iv.length !== 12 || !ct || ct.length < 16) return null;
  try {
    const aesKey = await deriveAesKey(material, keyName, 'decrypt');
    const additionalData = enc.encode(`v1:${envelope.kid}:${keyName}`);
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData },
      aesKey,
      ct,
    );
    return dec.decode(plain);
  } catch {
    return null;
  }
}

export function sanitizeEncryptedAiSecretsMap(raw: unknown): EncryptedAiSecretsMap {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const obj = raw as Record<string, unknown>;
  const out: EncryptedAiSecretsMap = {};
  for (const key of AI_SECRET_KEYS) {
    const item = obj[key];
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const e = item as Record<string, unknown>;
    if (e.v !== 1 || !isMasterKeyId(e.kid) || typeof e.iv !== 'string' || typeof e.ct !== 'string') continue;
    out[key] = { v: 1, kid: e.kid, iv: e.iv, ct: e.ct };
  }
  return out;
}

export async function decryptAiSecretsMap(
  env: WorkerEnvVars,
  stored: EncryptedAiSecretsMap,
): Promise<{ values: Partial<Record<AiSecretKey, string>>; unreadable: AiSecretKey[] }> {
  const values: Partial<Record<AiSecretKey, string>> = {};
  const unreadable: AiSecretKey[] = [];
  for (const key of AI_SECRET_KEYS) {
    const envelope = stored[key];
    if (!envelope) continue;
    const plain = await decryptAiSecret(env, key, envelope);
    if (plain != null && plain.length > 0) values[key] = plain;
    else unreadable.push(key);
  }
  return { values, unreadable };
}

export function aiSecretStatus(
  env: WorkerEnvVars,
  stored: EncryptedAiSecretsMap,
  unreadable: readonly AiSecretKey[] = [],
): AiSecretStatusItem[] {
  const badSet = new Set(unreadable);
  return AI_PROVIDER_SPECS.map(spec => {
    const envConfigured = Boolean((env[spec.keyName] || '').trim());
    const hasOverride = Boolean(stored[spec.keyName]);
    const overrideUnreadable = hasOverride && badSet.has(spec.keyName);
    const hasValidOverride = hasOverride && !overrideUnreadable;
    const source: 'override' | 'env' | 'none' = hasValidOverride
      ? 'override'
      : envConfigured
        ? 'env'
        : 'none';
    return {
      provider: spec.id,
      label: spec.label,
      modelPrefix: spec.modelPrefix,
      keyName: spec.keyName,
      baseUrlKey: spec.baseUrlKey,
      baseUrlPlaceholder: spec.baseUrlPlaceholder,
      note: spec.note,
      configured: hasValidOverride || envConfigured,
      source,
      envConfigured,
      hasOverride,
      overrideUnreadable,
    };
  });
}

// Prevent exfiltrating Cloudflare Worker env API keys to an admin-chosen Base URL host:
// any active *_BASE_URL override in /admin requires an admin-saved encrypted API key override
// for the same provider. When `onlyKeys` is supplied, only those Base URL keys are checked so
// an unrelated orphaned override (e.g. after secret rotation) cannot block other saves.
export function assertBaseUrlOverridesHaveKeys(
  overrides: RuntimeSettingsOverrides,
  aiSecretValues: Partial<Record<AiSecretKey, string>>,
  onlyKeys?: Iterable<AiBaseUrlKey>,
): void {
  const filter = onlyKeys ? new Set<AiBaseUrlKey>(onlyKeys) : null;
  for (const spec of AI_PROVIDER_SPECS) {
    if (filter && !filter.has(spec.baseUrlKey)) continue;
    if (!Object.prototype.hasOwnProperty.call(overrides, spec.baseUrlKey)) continue;
    const keyVal = (aiSecretValues[spec.keyName] || '').trim();
    if (!keyVal) {
      throw new Error(
        `Cannot override ${spec.baseUrlKey} without saving an encrypted ${spec.keyName} override in /admin (Worker env API keys are never forwarded to overridden hosts).`,
      );
    }
  }
}

// Build effective model credentials for in-Worker reviews.
// Defense in depth: if a *_BASE_URL override exists without an admin-saved encrypted key
// (e.g. after key rotation or from pre-existing storage), drop the env API key so a Worker
// secret can never be sent to an overridden host.
export function buildEffectiveModelEnv(
  env: WorkerEnvVars,
  overrides: RuntimeSettingsOverrides,
  aiSecretValues: Partial<Record<AiSecretKey, string>>,
): ModelEnv {
  const out: ModelEnv = extractModelEnv({
    ANTHROPIC_API_KEY: env.ANTHROPIC_API_KEY,
    ANTHROPIC_BASE_URL: env.ANTHROPIC_BASE_URL,
    OPENAI_API_KEY: env.OPENAI_API_KEY,
    OPENAI_BASE_URL: env.OPENAI_BASE_URL,
    GOOGLE_GENERATIVE_AI_API_KEY: env.GOOGLE_GENERATIVE_AI_API_KEY,
    GOOGLE_BASE_URL: env.GOOGLE_BASE_URL,
    MODEL_API_KEY: env.MODEL_API_KEY,
    MODEL_BASE_URL: env.MODEL_BASE_URL,
  });
  for (const spec of AI_PROVIDER_SPECS) {
    const overrideKey = (aiSecretValues[spec.keyName] || '').trim();
    const hasBaseUrlOverride = Object.prototype.hasOwnProperty.call(overrides, spec.baseUrlKey);
    if (overrideKey) {
      out[spec.keyName] = overrideKey;
      if (hasBaseUrlOverride) {
        const urlVal = (overrides[spec.baseUrlKey] || '').trim();
        if (urlVal) out[spec.baseUrlKey] = urlVal;
        else delete out[spec.baseUrlKey];
      }
    } else if (hasBaseUrlOverride) {
      delete out[spec.keyName];
      const urlVal = (overrides[spec.baseUrlKey] || '').trim();
      if (urlVal) out[spec.baseUrlKey] = urlVal;
      else delete out[spec.baseUrlKey];
    }
  }
  return out;
}
