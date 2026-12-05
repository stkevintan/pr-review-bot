// The Hub Durable Object: keeps review tasks in SQLite, hands them to providers, holds the
// self-hosted runners' WebSockets, and reconciles against GitHub so no head goes unreviewed.
import { DurableObject } from 'cloudflare:workers';
import { GitHubApp } from './github.ts';
import {
  buildProvider,
  GitHubActions,
  type CascadeStage,
  type InWorker,
  type ProviderNode,
  type SchedulableTask,
} from './providers.ts';
import {
  AI_BASE_URL_KEYS,
  AI_SECRET_KEYS,
  envDefaultsSnapshot,
  graphqlAuthorAllowed,
  mergeValidatedOverrides,
  reopenWaitMs,
  safeEqual,
  sanitizeStoredOverrides,
  settings,
  validateAiBaseUrl,
  validateAiSecretValue,
  type AiBaseUrlKey,
  type AiSecretKey,
  type RuntimeSettingsOverrides,
  type WorkerEnvVars,
  type WorkerSettings,
} from './util.ts';
import type { AdminConfigSnapshot } from './admin.ts';
import {
  AI_PROVIDER_SPECS,
  aiSecretStatus,
  assertBaseUrlOverridesHaveKeys,
  buildEffectiveModelEnv,
  decryptAiSecretsMap,
  encryptAiSecret,
  sanitizeEncryptedAiSecretsMap,
  type AiSecretStatusItem,
  type EncryptedAiSecretsMap,
  type EncryptedSecretEnvelope,
} from './secrets.ts';
import { reviewWithModel, type ModelEnv } from './llm.ts';
import { publishDiagram } from './assets.ts';
import { github } from '../../core/github.ts';
import { runReviewTask, runControlTask } from '../../core/task.ts';
import { buildDiffPrompt, buildThreadDiffPrompt, THREAD_SCHEMA } from '../../core/prompt.ts';
import { runThreadTask, threadText } from '../../core/thread.ts';
import { previousSection, BASE_MERGED_NOTE } from '../../core/history.ts';
import { formatLinkedIssues } from '../../core/issues.ts';
import {
  filterDiff,
  matchPathInstructions,
  formatPathInstructions,
  parseCommand,
  lastPauseMarkerInfo,
  controlHandledInComments,
  isControlSuperseded,
} from '../../core/repo-config.ts';
import type {
  ModelReviewOutput,
  TaskExecutionResult,
  TaskPayload,
  TaskTrigger,
  ThreadModelOutput,
  Verdict,
} from '../../core/types.ts';

export interface WorkerEnv extends WorkerEnvVars {
  HUB: DurableObjectNamespace;
}

const MAX_ATTEMPTS = 3;
const LEASE_MS = 60 * 60 * 1000;        // no result this long after it started (claimed / assigned) = retried; > the 45-minute job timeout
const CLAIM_MS = 10 * 60 * 1000;        // a dispatched workflow that never claimed its task by then is retried
const ORPHAN_MS = 2 * 60 * 1000;        // a task whose self-hosted runner dropped and did not come back is re-offered
const POOL_ORPHAN_MS = 30 * 1000;       // ephemeral Actions pool VMs rarely reconnect after dropping
const TICK_MS = 15 * 1000;              // alarm cadence while tasks are pending or assigned
const KEEP_MS = 14 * 24 * 3600 * 1000;  // finished tasks are kept this long
const TERMINAL: readonly TaskState[] = ['done', 'skipped', 'failed'];
const CHECK_NAME = 'pr-review-bot';
// What runners may do with a task's token (never push code), and what reconciliation needs.
const RUNNER_PERMISSIONS = { contents: 'read', pull_requests: 'write', issues: 'write', metadata: 'read' } as const;
const READ_ONLY = { contents: 'read', pull_requests: 'read', issues: 'read', metadata: 'read' } as const;

type TaskState = 'pending' | 'assigned' | 'done' | 'skipped' | 'failed';

type TaskRow = {
  id: number;
  key: string;
  repo: string;
  pr: number;
  head_sha: string | null;
  trigger: string;
  comment_id: number | null;
  installation_id: number | null;
  state: string;
  provider: string | null;
  runner: string | null;
  assigned_at: number | null;
  claimed_at: number | null;
  orphan_at: number | null;
  attempts: number;
  sched: string;
  detail: string | null;
  source: string | null;
  created_at: number;
  updated_at: number;
  pending_since: number | null;
  again: number;
  check_id: number | null;
  check_state: string | null;
  verdict: string | null;
  review_url: string | null;
  requester: string | null;
  retry_at: number | null;
  reopens: number;
  repo_private: number | null;
};

type LoadedTask = Omit<TaskRow, 'sched' | 'trigger' | 'state'> & SchedulableTask & {
  trigger: TaskTrigger;
  state: TaskState;
};

type TaskUpdateFields = Partial<Omit<TaskRow, 'id' | 'sched' | 'updated_at'>>;

type IdRow = { id: number };
type CountRow = { n: number };
type KvRow = { v: string };
type StateCountRow = { state: string; n: number };
type RecentTaskRow = {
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
};

type PoolBootRow = {
  id: string;
  provider: string;
  started_at: number;
};

interface PoolBootBackoff {
  fails: number;
  until: number;
}

interface RunnerAttachment {
  authed: boolean;
  id?: string;
  name?: string;
  capacity?: number;
  at?: number;
  group?: string;
  draining?: boolean;
}

interface AuthedRunnerAttachment {
  authed: true;
  id: string;
  name: string;
  capacity: number;
  at: number;
  group: string;
  draining: boolean;
}

interface ConnectedRunner {
  ws: WebSocket;
  st: AuthedRunnerAttachment;
}

interface FreeRunner extends ConnectedRunner {
  free: number;
}

interface HubEventPayload {
  trigger: TaskTrigger;
  repo: string;
  repoPrivate?: boolean;
  pr: number;
  prAuthor?: string;
  headSha?: string;
  commentId?: number;
  rootId?: number;
  requester?: string;
  installationId?: number;
  delivery?: string;
}

interface UpsertTaskInput {
  repo: string;
  repoPrivate?: boolean;
  pr: number;
  headSha?: string;
  trigger: TaskTrigger;
  commentId?: number;
  rootId?: number;
  requester?: string;
  installationId?: number;
  source: string;
  force?: boolean;
}

interface ResultPayload {
  attempt?: number;
  runnerId?: string;
  status?: string;
  reason?: string;
  reviewId?: number;
  verdict?: Verdict | string;
  reviewUrl?: string;
  resolve?: unknown[];
  diagram?: unknown;
}

interface RunnerWsMessage extends ResultPayload {
  type?: string;
  token?: string;
  name?: string;
  capacity?: number;
  group?: string;
  bootId?: string;
  draining?: boolean;
  running?: unknown[];
  id?: number;
}

interface InstallationSummary {
  id: number;
  suspended_at?: string | null;
  account: {
    login: string;
    type: string;
  };
}

interface ResolveNodesData {
  nodes?: Array<{
    id?: string;
    isResolved?: boolean;
    pullRequest?: {
      number?: number;
      repository?: { nameWithOwner?: string };
    };
    comments?: {
      nodes?: Array<{ author?: { login?: string } }>;
    };
  } | null>;
}

interface ReconcileSearchPr {
  number: number;
  headRefOid: string;
  author?: { login?: string } | null;
  repository?: { nameWithOwner: string; isPrivate?: boolean } | null;
  reviews: {
    nodes: Array<{
      author?: { login?: string } | null;
      commit?: { oid?: string } | null;
      submittedAt: string;
      body?: string | null;
    }>;
  };
  comments: {
    nodes: Array<{
      databaseId: number;
      body?: string | null;
      createdAt: string;
      author?: { login?: string } | null;
    } | null>;
  };
  reviewThreads?: {
    nodes: Array<{
      isResolved: boolean;
      opening: { nodes: Array<{ databaseId: number; author?: { login?: string } | null }> };
      latest: { nodes: Array<{ databaseId: number; createdAt: string; author?: { login?: string } | null }> };
    }>;
  };
}

interface ReconcileSearchData {
  search: {
    pageInfo?: { hasNextPage: boolean; endCursor: string | null };
    nodes: Array<ReconcileSearchPr | null>;
  };
}

interface CheckRunOutcome {
  conclusion: 'neutral' | 'skipped' | 'success' | 'failure';
  output: {
    title: string;
    summary: string;
  };
}

export class Hub extends DurableObject<WorkerEnv> {
  declare env: WorkerEnv;
  sql: SqlStorage;
  overrides: RuntimeSettingsOverrides;
  cfg: WorkerSettings;
  aiSecretEnvelopes: EncryptedAiSecretsMap = {};
  aiSecretValues: Partial<Record<AiSecretKey, string>> = {};
  aiSecretUnreadable: AiSecretKey[] = [];
  checkChains: Map<number, Promise<void>>;
  app: GitHubApp;
  provider: ProviderNode<LoadedTask>;
  dispatching = false;
  redispatch = false;
  poolDemandMap = new Map<string, number>();

  constructor(ctx: DurableObjectState, env: WorkerEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE NOT NULL,
      repo TEXT NOT NULL, pr INTEGER NOT NULL, head_sha TEXT, trigger TEXT NOT NULL, comment_id INTEGER,
      installation_id INTEGER, state TEXT NOT NULL, provider TEXT, runner TEXT, assigned_at INTEGER,
      claimed_at INTEGER, orphan_at INTEGER, attempts INTEGER NOT NULL DEFAULT 0, sched TEXT NOT NULL DEFAULT '{}',
      detail TEXT, source TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`);
    this.sql.exec('CREATE INDEX IF NOT EXISTS tasks_state ON tasks (state)');
    try { this.sql.exec('ALTER TABLE tasks ADD COLUMN pending_since INTEGER'); } catch {} // since it last became pending
    try { this.sql.exec('ALTER TABLE tasks ADD COLUMN again INTEGER NOT NULL DEFAULT 0'); } catch {} // run once more when it ends
    for (const col of ['check_id INTEGER', 'check_state TEXT', 'verdict TEXT', 'review_url TEXT', 'requester TEXT', 'retry_at INTEGER', 'reopens INTEGER NOT NULL DEFAULT 0', 'repo_private INTEGER']) {
      try { this.sql.exec(`ALTER TABLE tasks ADD COLUMN ${col}`); } catch {} // the task's Check Run, visibility, and what it reports
    }
    this.checkChains = new Map();
    this.sql.exec('CREATE TABLE IF NOT EXISTS deliveries (delivery TEXT PRIMARY KEY, at INTEGER NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS pool_boots (id TEXT PRIMARY KEY, provider TEXT NOT NULL, started_at INTEGER NOT NULL)');
    this.overrides = this.loadOverrides();
    this.cfg = settings(env, this.overrides);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}'));
    this.app = new GitHubApp({
      appId: env.GITHUB_APP_ID || '',
      privateKey: env.GITHUB_APP_PRIVATE_KEY || '',
      api: this.cfg.api,
      userAgent: this.cfg.bot,
    });
    this.provider = buildProvider<LoadedTask, FreeRunner>(this.cfg.provider, this);
    ctx.blockConcurrencyWhile(async () => {
      await this.loadAiSecrets();
    });
  }

  async loadAiSecrets(): Promise<void> {
    const raw = this.sql.exec<KvRow>(`SELECT v FROM kv WHERE k = 'admin_ai_secrets'`).toArray()[0]?.v;
    if (!raw) {
      this.aiSecretEnvelopes = {};
      this.aiSecretValues = {};
      this.aiSecretUnreadable = [];
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      this.aiSecretEnvelopes = {};
      this.aiSecretValues = {};
      this.aiSecretUnreadable = [];
      return;
    }
    const envelopes = sanitizeEncryptedAiSecretsMap(parsed);
    const { values, unreadable } = await decryptAiSecretsMap(this.env, envelopes);
    this.aiSecretEnvelopes = envelopes;
    this.aiSecretValues = values;
    this.aiSecretUnreadable = unreadable;
  }

  aiSecretsSnapshot(): AiSecretStatusItem[] {
    return aiSecretStatus(this.env, this.aiSecretEnvelopes, this.aiSecretUnreadable);
  }

  modelEnv(): ModelEnv {
    return buildEffectiveModelEnv(this.env, this.overrides, this.aiSecretValues);
  }

  loadOverrides(): RuntimeSettingsOverrides {
    const raw = this.sql.exec<KvRow>(`SELECT v FROM kv WHERE k = 'admin_settings'`).toArray()[0]?.v;
    if (!raw) return {};
    try {
      return sanitizeStoredOverrides(JSON.parse(raw));
    } catch {
      return {};
    }
  }

  configSnapshot(): AdminConfigSnapshot {
    const defaults = envDefaultsSnapshot(this.env);
    return {
      effective: {
        CHECK: this.cfg.check,
        REVIEW_AUTHORS: this.cfg.authors.join(', '),
        ADMIN_USERS: this.cfg.adminUsers.join(', '),
        DIAGRAMS: this.cfg.diagrams ? 'on' : 'off',
        DIAGRAM_BRANCH: this.cfg.diagramBranch,
        PROVIDER: this.cfg.provider,
        NOTIFY_WEBHOOK: this.cfg.notifyWebhook,
        ANTHROPIC_BASE_URL: this.overrides.ANTHROPIC_BASE_URL ?? defaults.ANTHROPIC_BASE_URL,
        OPENAI_BASE_URL: this.overrides.OPENAI_BASE_URL ?? defaults.OPENAI_BASE_URL,
        GOOGLE_BASE_URL: this.overrides.GOOGLE_BASE_URL ?? defaults.GOOGLE_BASE_URL,
        MODEL_BASE_URL: this.overrides.MODEL_BASE_URL ?? defaults.MODEL_BASE_URL,
      },
      envDefaults: defaults,
      overrides: { ...this.overrides },
      readonly: {
        botSlug: this.cfg.bot,
        appId: this.cfg.appId,
        githubApi: this.cfg.api,
        oauthClientId: (this.env.GITHUB_OAUTH_CLIENT_ID || '').trim(),
      },
    };
  }

  async applyOverrides(
    nextOverrides: RuntimeSettingsOverrides,
    opts: { clearAiSecrets?: boolean } = {},
  ): Promise<AdminConfigSnapshot> {
    const prevProvider = this.cfg.provider;
    const nextCfg = settings(this.env, nextOverrides);
    const nextProvider = buildProvider<LoadedTask, FreeRunner>(nextCfg.provider, this);
    if (Object.keys(nextOverrides).length === 0) {
      this.sql.exec(`DELETE FROM kv WHERE k = 'admin_settings'`);
    } else {
      this.sql.exec(`INSERT OR REPLACE INTO kv (k, v) VALUES ('admin_settings', ?)`, JSON.stringify(nextOverrides));
    }
    if (opts.clearAiSecrets) {
      this.sql.exec(`DELETE FROM kv WHERE k = 'admin_ai_secrets'`);
      this.aiSecretEnvelopes = {};
      this.aiSecretValues = {};
      this.aiSecretUnreadable = [];
    }
    if (nextCfg.provider !== prevProvider) {
      this.sql.exec(`UPDATE tasks SET sched = '{}' WHERE state = 'pending'`);
    }
    this.overrides = nextOverrides;
    this.cfg = nextCfg;
    this.provider = nextProvider;
    await this.dispatch();
    return this.configSnapshot();
  }

  async applyAiProvidersUpdate(body: {
    keys?: Record<string, unknown>;
    baseUrls?: Record<string, unknown>;
  }): Promise<{ config: AdminConfigSnapshot; aiSecrets: AiSecretStatusItem[] }> {
    const allowedSecretSet = new Set<string>(AI_SECRET_KEYS);
    const allowedBaseUrlSet = new Set<string>(AI_BASE_URL_KEYS);

    // 1. Validate inputs and perform all async Web Crypto encryption BEFORE reading
    // mutable Hub state so concurrent admin saves cannot suffer a lost update across awaits.
    const validatedBaseUrls: Partial<Record<AiBaseUrlKey, string>> = {};
    if (body.baseUrls !== undefined) {
      if (!body.baseUrls || typeof body.baseUrls !== 'object' || Array.isArray(body.baseUrls)) {
        throw new Error('baseUrls must be an object');
      }
      for (const [k, v] of Object.entries(body.baseUrls)) {
        if (!allowedBaseUrlSet.has(k)) throw new Error(`Unknown AI base URL setting: "${k}"`);
        const urlKey = k as AiBaseUrlKey;
        validatedBaseUrls[urlKey] = validateAiBaseUrl(urlKey, v);
      }
    }

    const clearedKeys = new Set<AiSecretKey>();
    const encryptedUpdates = new Map<AiSecretKey, { valid: string; envelope: EncryptedSecretEnvelope }>();
    if (body.keys !== undefined) {
      if (!body.keys || typeof body.keys !== 'object' || Array.isArray(body.keys)) {
        throw new Error('keys must be an object');
      }
      for (const [k, v] of Object.entries(body.keys)) {
        if (!allowedSecretSet.has(k)) throw new Error(`Unknown AI secret key: "${k}"`);
        const keyName = k as AiSecretKey;
        if (v === null) {
          clearedKeys.add(keyName);
        } else {
          const valid = validateAiSecretValue(keyName, v);
          const envelope = await encryptAiSecret(this.env, keyName, valid);
          encryptedUpdates.set(keyName, { valid, envelope });
        }
      }
    }

    // 2. Read latest state, merge, validate invariants, and commit to SQLite synchronously
    // (zero awaits between reading this.overrides/this.aiSecret* and writing SQLite).
    const nextEnvelopes: EncryptedAiSecretsMap = { ...this.aiSecretEnvelopes };
    const nextValues: Partial<Record<AiSecretKey, string>> = { ...this.aiSecretValues };
    const nextUnreadable = new Set<AiSecretKey>(this.aiSecretUnreadable);
    const secretsChanged = clearedKeys.size > 0 || encryptedUpdates.size > 0;

    for (const keyName of clearedKeys) {
      delete nextEnvelopes[keyName];
      delete nextValues[keyName];
      nextUnreadable.delete(keyName);
    }
    for (const [keyName, { valid, envelope }] of encryptedUpdates) {
      nextEnvelopes[keyName] = envelope;
      nextValues[keyName] = valid;
      nextUnreadable.delete(keyName);
    }

    // When clearing a key override, also drop any matching *_BASE_URL override back to env default
    // (unless the caller explicitly set that baseUrlKey) so Worker env secrets are never sent to an
    // overridden host and the Clear button never fails on an orphaned URL override.
    const autoClearedBaseUrls: AiBaseUrlKey[] = [];
    for (const keyName of clearedKeys) {
      const spec = AI_PROVIDER_SPECS.find(s => s.keyName === keyName);
      if (
        spec &&
        !Object.prototype.hasOwnProperty.call(validatedBaseUrls, spec.baseUrlKey) &&
        Object.prototype.hasOwnProperty.call(this.overrides, spec.baseUrlKey)
      ) {
        autoClearedBaseUrls.push(spec.baseUrlKey);
      }
    }

    const overridesTouched = Object.keys(validatedBaseUrls).length > 0 || autoClearedBaseUrls.length > 0;
    const baseOverrides: RuntimeSettingsOverrides = { ...this.overrides };
    for (const urlKey of autoClearedBaseUrls) {
      delete baseOverrides[urlKey];
    }
    const nextOverrides = Object.keys(validatedBaseUrls).length > 0
      ? mergeValidatedOverrides(baseOverrides, validatedBaseUrls, this.env)
      : baseOverrides;

    const touchedBaseUrls = new Set<AiBaseUrlKey>(Object.keys(validatedBaseUrls) as AiBaseUrlKey[]);
    for (const keyName of clearedKeys) {
      const spec = AI_PROVIDER_SPECS.find(s => s.keyName === keyName);
      if (spec) touchedBaseUrls.add(spec.baseUrlKey);
    }
    for (const keyName of encryptedUpdates.keys()) {
      const spec = AI_PROVIDER_SPECS.find(s => s.keyName === keyName);
      if (spec) touchedBaseUrls.add(spec.baseUrlKey);
    }
    assertBaseUrlOverridesHaveKeys(nextOverrides, nextValues, touchedBaseUrls);

    let nextCfg = this.cfg;
    let nextProvider = this.provider;
    if (overridesTouched) {
      nextCfg = settings(this.env, nextOverrides);
      nextProvider = buildProvider<LoadedTask, FreeRunner>(nextCfg.provider, this);
    }

    if (secretsChanged) {
      if (Object.keys(nextEnvelopes).length === 0) {
        this.sql.exec(`DELETE FROM kv WHERE k = 'admin_ai_secrets'`);
      } else {
        this.sql.exec(`INSERT OR REPLACE INTO kv (k, v) VALUES ('admin_ai_secrets', ?)`, JSON.stringify(nextEnvelopes));
      }
      this.aiSecretEnvelopes = nextEnvelopes;
      this.aiSecretValues = nextValues;
      this.aiSecretUnreadable = [...nextUnreadable];
    }

    if (overridesTouched) {
      const prevProvider = this.cfg.provider;
      if (Object.keys(nextOverrides).length === 0) {
        this.sql.exec(`DELETE FROM kv WHERE k = 'admin_settings'`);
      } else {
        this.sql.exec(`INSERT OR REPLACE INTO kv (k, v) VALUES ('admin_settings', ?)`, JSON.stringify(nextOverrides));
      }
      if (nextCfg.provider !== prevProvider) {
        this.sql.exec(`UPDATE tasks SET sched = '{}' WHERE state = 'pending'`);
      }
      this.overrides = nextOverrides;
      this.cfg = nextCfg;
      this.provider = nextProvider;
    }

    if (secretsChanged || overridesTouched) {
      await this.dispatch();
    }

    return { config: this.configSnapshot(), aiSecrets: this.aiSecretsSnapshot() };
  }

  // ---------- HTTP from the Worker ----------
  override async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === '/connect') return this.accept();
    if (p === '/event') {
      const ev = await req.json<HubEventPayload>();
      if (ev.trigger === 'auto' && ev.prAuthor !== undefined && this.cfg.authors.length &&
          !this.cfg.authors.includes(String(ev.prAuthor).toLowerCase())) {
        return new Response(null, { status: 204 });
      }
      if (ev.delivery) {
        const fresh = this.sql.exec('INSERT OR IGNORE INTO deliveries (delivery, at) VALUES (?, ?) RETURNING delivery', ev.delivery, Date.now()).toArray().length;
        if (!fresh) return new Response('duplicate delivery', { status: 202 });
      }
      if (ev.trigger === 'pause' || ev.trigger === 'resume') {
        const r = await this.handleControl(ev);
        return new Response(r?.status === 'done' ? (r.paused ? 'paused' : 'resumed') : (r?.reason || 'ignored'), { status: 202 });
      }
      const t = this.upsertTask({ ...ev, source: 'webhook', force: true });
      await this.dispatch();
      return new Response(t ? `task ${t}` : 'nothing to do', { status: 202 });
    }
    if (p === '/reconcile') { const n = await this.reconcile(); return Response.json({ created: n }); }
    if (p === '/admin/auth-config' && req.method === 'GET') {
      return Response.json({
        hasOverride: Object.prototype.hasOwnProperty.call(this.overrides, 'ADMIN_USERS'),
        adminUsers: this.cfg.adminUsers,
      });
    }
    if (p === '/admin/state' && req.method === 'GET') {
      return Response.json({
        status: this.status(),
        config: this.configSnapshot(),
        aiSecrets: this.aiSecretsSnapshot(),
      });
    }
    if (p === '/admin/settings' && req.method === 'POST') {
      let body: { reset?: boolean; patch?: Record<string, unknown>; actorLogin?: string | null };
      try {
        body = await req.json<{ reset?: boolean; patch?: Record<string, unknown>; actorLogin?: string | null }>();
      } catch {
        return Response.json({ error: 'Invalid JSON body' }, { status: 400 });
      }
      try {
        const patch = body.patch || {};
        const nextOverrides = body.reset
          ? {}
          : mergeValidatedOverrides(this.overrides, patch, this.env);
        if (!body.reset) {
          const touchedBaseUrls = AI_BASE_URL_KEYS.filter(k => Object.prototype.hasOwnProperty.call(patch, k));
          assertBaseUrlOverridesHaveKeys(nextOverrides, this.aiSecretValues, touchedBaseUrls);
        }
        const actor = typeof body.actorLogin === 'string' ? body.actorLogin.trim().toLowerCase() : '';
        if (actor) {
          const nextUsers = settings(this.env, nextOverrides).adminUsers;
          if (!nextUsers.includes(actor)) {
            return Response.json({
              error: body.reset
                ? `Cannot reset ADMIN_USERS to env defaults because your GitHub login (@${actor}) is not in wrangler.jsonc ADMIN_USERS.`
                : `Cannot remove your own GitHub login (@${actor}) from ADMIN_USERS while signed in with GitHub.`,
            }, { status: 400 });
          }
        }
        const config = await this.applyOverrides(nextOverrides, { clearAiSecrets: Boolean(body.reset) });
        return Response.json({ ok: true, config, aiSecrets: this.aiSecretsSnapshot() });
      } catch (err) {
        return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 400 });
      }
    }
    if (p === '/admin/ai-secrets' && req.method === 'POST') {
      let body: { keys?: Record<string, unknown>; baseUrls?: Record<string, unknown> };
      try {
        body = await req.json<{ keys?: Record<string, unknown>; baseUrls?: Record<string, unknown> }>();
      } catch {
        return Response.json({ error: 'Invalid JSON body' }, { status: 400 });
      }
      try {
        const updated = await this.applyAiProvidersUpdate(body || {});
        return Response.json({ ok: true, ...updated });
      } catch (err) {
        return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 400 });
      }
    }
    let m: RegExpMatchArray | null;
    if ((m = p.match(/^\/tasks\/(\d+)\/claim$/))) return this.claim(Number(m[1]));
    if ((m = p.match(/^\/tasks\/(\d+)\/result$/))) {
      const body = await req.json<ResultPayload>();
      const ok = await this.result(Number(m[1]), body, row => {
        const kind = row.provider && this.kindOf(row.provider);
        if (kind === 'github-actions' && !row.runner) return true;
        return (kind === 'self-hosted' || (kind === 'github-actions' && !!row.runner))
          && typeof body.runnerId === 'string' && body.runnerId.length > 0
          && (row.runner === body.runnerId || row.orphan_at != null);
      });
      return new Response(ok ? 'ok' : 'unknown task', { status: ok ? 200 : 404 });
    }
    if (p === '/status') return Response.json(this.status());
    return new Response('not found', { status: 404 });
  }

  // ---------- tasks ----------
  row(id: number): TaskRow | undefined {
    return this.sql.exec<TaskRow>('SELECT * FROM tasks WHERE id = ?', id).toArray()[0];
  }

  load(r: TaskRow | undefined): LoadedTask | null {
    if (!r) return null;
    return {
      ...r,
      trigger: r.trigger as TaskTrigger,
      state: r.state as TaskState,
      sched: JSON.parse(r.sched || '{}') as Record<string, CascadeStage>,
    };
  }

  save(t: LoadedTask, fields: TaskUpdateFields): void {
    const now = Date.now();
    const nextFields: TaskUpdateFields = fields.state === 'pending' ? { ...fields, pending_since: now } : fields;
    const entries = Object.entries(nextFields) as Array<[keyof TaskUpdateFields, SqlStorageValue]>;
    // An empty `fields` still saves the schedule (a cascade's stage while the task waits).
    this.sql.exec(
      `UPDATE tasks SET ${entries.map(([c]) => `${c} = ?, `).join('')}sched = ?, updated_at = ? WHERE id = ?`,
      ...entries.map(([, v]) => v),
      JSON.stringify(t.sched || {}),
      now,
      t.id,
    );
    Object.assign(t, nextFields, { updated_at: now });
    if (nextFields.state) this.syncCheckLater(t.id);
  }

  /** Creates or re-opens the task for an event; returns its id, or null when nothing is to be done. */
  upsertTask({ repo, repoPrivate, pr, headSha, trigger, commentId, rootId, requester, installationId, source, force }: UpsertTaskInput): number | null {
    const now = Date.now();
    const repoPrivateVal = typeof repoPrivate === 'boolean' ? (repoPrivate ? 1 : 0) : null;
    // One task per review thread: follow-ups of one thread never run side by side.
    const key = trigger === 'command' ? `cmd:${repo}:${commentId}` : trigger === 'thread' ? `thread:${repo}:${rootId || commentId}`
      : trigger === 'rerun' ? `rerun:${repo}:${commentId}` : `${repo}#${pr}@${headSha}`;
    if (trigger === 'auto') {
      // A newer head supersedes reviews of older ones that have not started yet.
      const gone = this.sql.exec<IdRow>(`UPDATE tasks SET state = 'skipped', detail = 'superseded by a newer head', updated_at = ?
        WHERE repo = ? AND pr = ? AND trigger = 'auto' AND state = 'pending' AND key != ? RETURNING id`, now, repo, pr, key).toArray();
      for (const g of gone) this.syncCheckLater(g.id); // their Checks complete as skipped
    }
    const old = this.sql.exec<TaskRow>('SELECT * FROM tasks WHERE key = ?', key).toArray()[0];
    if (!old) {
      const id = this.sql.exec<IdRow>(`INSERT INTO tasks (key, repo, pr, head_sha, trigger, comment_id, requester, installation_id, repo_private, state, source, created_at, updated_at, pending_since)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?) RETURNING id`, key, repo, pr, headSha || null, trigger, commentId || null, requester || null,
        installationId || null, repoPrivateVal, source, now, now, now).one().id;
      this.syncCheckLater(id);
      return id;
    }
    if (!TERMINAL.includes(old.state as TaskState)) {
      if (repoPrivateVal !== null && repoPrivateVal !== old.repo_private) {
        this.sql.exec('UPDATE tasks SET repo_private = ? WHERE id = ?', repoPrivateVal, old.id);
      }
      if (trigger === 'thread' && commentId && commentId !== old.comment_id) {
        // A new reply in a thread being followed up: a pending task picks it up anyway; a running one runs again.
        this.sql.exec('UPDATE tasks SET comment_id = ?, again = CASE WHEN state = ? THEN 1 ELSE again END WHERE id = ?', commentId, 'assigned', old.id);
      }
      return old.id;
    }
    let reopenForce = !!force;
    if (trigger === 'thread' && commentId && commentId !== old.comment_id) reopenForce = true; // a new reply, not a repeat
    // Finished before. A webhook (reopened, redelivered) re-opens it; the reviewer checks GitHub and skips
    // what is already reviewed. The reconciliation leaves recently finished tasks alone (and backs off
    // repeated reopens of a failing task so a lasting error does not spin forever).
    if (!reopenForce && now - old.updated_at < reopenWaitMs(old.state, old.reopens)) return null;
    const reopens = !reopenForce && old.state === 'failed' ? (old.reopens || 0) + 1 : 0;
    this.sql.exec(`UPDATE tasks SET state = 'pending', attempts = 0, reopens = ?, sched = '{}', provider = NULL, runner = NULL, assigned_at = NULL,
      claimed_at = NULL, orphan_at = NULL, detail = NULL, retry_at = NULL, pending_since = ?, source = ?, installation_id = COALESCE(?, installation_id),
      repo_private = COALESCE(?, repo_private), comment_id = COALESCE(?, comment_id), again = 0, requester = COALESCE(?, requester), updated_at = ? WHERE id = ?`,
      reopens, now, source, installationId || null, repoPrivateVal, commentId || null, requester || null, now, old.id);
    // A re-run asked for again, or a task that ended without a review (skipped, failed) and now runs
    // again, gets a Check of its own; a reviewed task keeps its completed Check, so a redelivered event
    // cannot turn a finished verdict back into "queued".
    if (trigger === 'rerun' || old.state !== 'done') this.sql.exec('UPDATE tasks SET check_id = NULL, check_state = NULL, verdict = NULL, review_url = NULL WHERE id = ?', old.id);
    this.syncCheckLater(old.id);
    return old.id;
  }

  /** The provider at a stored path, or null when the configured tree no longer has it (PROVIDER changed). */
  nodeAt(path: string | null): ProviderNode<LoadedTask> | null {
    if (!path) return null;
    let node: ProviderNode<LoadedTask> | undefined = this.provider;
    for (const i of String(path).split('.').slice(1)) {
      node = node?.children?.[Number(i)];
      if (!node) return null;
    }
    return node;
  }

  kindOf(path: string | null): ProviderNode<LoadedTask>['kind'] | null {
    return this.nodeAt(path)?.kind || null;
  }

  inflight(path: string): number {
    return this.sql.exec<CountRow>(`SELECT COUNT(*) AS n FROM tasks WHERE state = 'assigned' AND provider = ?`, path).one().n;
  }

  async tokenFor(t: LoadedTask): Promise<string> {
    let id = t.installation_id;
    if (!id) { id = await this.app.repoInstallation(t.repo); this.save(t, { installation_id: id }); }
    // Reviews may run 40 minutes: hand out a token with most of its hour left.
    return (await this.app.installationToken(id, t.repo, 50 * 60 * 1000, { ...RUNNER_PERMISSIONS })).token;
  }

  taskBody(t: LoadedTask): TaskPayload {
    return {
      repo: t.repo,
      pr: t.pr,
      trigger: t.trigger,
      ...(t.head_sha ? { headSha: t.head_sha } : {}),
      ...(t.comment_id ? { commentId: t.comment_id } : {}),
      ...(t.requester ? { requester: t.requester } : {}),
      ...(this.cfg.check === 'full' && t.trigger !== 'thread' ? { verdicts: true } : {}),
      ...(this.cfg.diagrams && !['thread', 'control'].includes(t.trigger) ? { diagrams: true } : {}),
    };
  }

  /** Offers every pending task to the provider tree, oldest first. */
  async dispatch(): Promise<void> {
    if (this.dispatching) { this.redispatch = true; return; }
    this.dispatching = true;
    try {
      do {
        this.redispatch = false;
        this.poolDemandMap.clear();
        const pending = this.sql
          .exec<TaskRow>(`SELECT * FROM tasks WHERE state = 'pending' AND (retry_at IS NULL OR retry_at <= ?) ORDER BY id LIMIT 50`, Date.now())
          .toArray()
          .map(r => this.load(r))
          .filter((t): t is LoadedTask => t !== null);
        for (const t of pending) {
          try {
            const r = await this.provider.offer(t);
            if (r !== 'assigned') this.save(t, {}); // keep the cascade's stage
          } catch (e) { this.notify(`dispatching ${t.repo}#${t.pr} failed: ${e instanceof Error ? e.message : String(e)}`, 'dispatch-error'); }
        }
      } while (this.redispatch);
      this.shrinkExcessPoolRunners();
    } finally { this.dispatching = false; }
    await this.schedule();
  }

  // ---------- self-hosted and pooled WebSocket runners ----------
  runners(group?: string, includeDraining = false): ConnectedRunner[] {
    const out: ConnectedRunner[] = [];
    for (const ws of this.ctx.getWebSockets()) {
      const st = ws.deserializeAttachment() as RunnerAttachment | null;
      if (!st?.authed || !st.id) continue;
      const g = st.group || '';
      const draining = Boolean(st.draining);
      if (group !== undefined && g !== group) continue;
      if (!includeDraining && draining) continue;
      out.push({
        ws,
        st: {
          authed: true,
          id: st.id,
          name: st.name || '',
          capacity: st.capacity || 1,
          at: st.at || 0,
          group: g,
          draining,
        },
      });
    }
    return out;
  }

  runnerCount(group = ''): number { return this.runners(group).length; }

  lastRunnerSeen(): number {
    if (this.runnerCount('')) return Date.now();
    return Number(this.sql.exec<KvRow>(`SELECT v FROM kv WHERE k = 'runner_seen'`).toArray()[0]?.v || 0);
  }

  freeRunner(group = ''): FreeRunner | null {
    let best: FreeRunner | null = null;
    for (const r of this.runners(group)) {
      const busy = this.sql.exec<CountRow>(`SELECT COUNT(*) AS n FROM tasks WHERE state = 'assigned' AND runner = ?`, r.st.id).one().n;
      const free = r.st.capacity - busy;
      if (free > 0 && (!best || free > best.free)) best = { ...r, free };
    }
    return best;
  }

  async assignToRunner(t: LoadedTask, path: string, runner: FreeRunner): Promise<void> {
    const token = await this.tokenFor(t);
    const now = Date.now();
    this.save(t, { state: 'assigned', provider: path, runner: runner.st.id, assigned_at: now, claimed_at: now, orphan_at: null });
    runner.ws.send(JSON.stringify({ type: 'task', id: t.id, attempt: t.attempts, task: this.taskBody(t), token }));
  }

  accept(): Response {
    for (const ws of this.ctx.getWebSockets()) {
      const st = ws.deserializeAttachment() as RunnerAttachment | null;
      if (!st?.authed && Date.now() - (st?.at || 0) > 10000) { try { ws.close(4001, 'unauthorized'); } catch {} }
    }
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ authed: false, at: Date.now() } satisfies RunnerAttachment);
    return new Response(null, { status: 101, webSocket: client });
  }

  override async webSocketMessage(ws: WebSocket, raw: string | ArrayBuffer): Promise<void> {
    let m: RunnerWsMessage;
    try { m = JSON.parse(typeof raw === 'string' ? raw : new TextDecoder().decode(raw)) as RunnerWsMessage; }
    catch { ws.close(1003, 'bad message'); return; }
    const st = (ws.deserializeAttachment() as RunnerAttachment | null) || { authed: false };
    if (!st.authed) {
      if (m.type !== 'hello' || typeof m.token !== 'string' || !safeEqual(m.token, this.env.RUNNER_TOKEN || '')) {
        ws.close(4001, 'unauthorized');
        return;
      }
      const id = crypto.randomUUID();
      const group = String(m.group || '').slice(0, 64);
      const att: AuthedRunnerAttachment = {
        authed: true,
        id,
        name: String(m.name || '').slice(0, 64),
        capacity: Math.max(1, Math.min(16, Number(m.capacity) || 1)),
        at: Date.now(),
        group,
        draining: Boolean(m.draining),
      };
      ws.serializeAttachment(att);
      ws.send(JSON.stringify({ type: 'ready', runnerId: id }));
      if (att.draining) ws.send(JSON.stringify({ type: 'drain_ack' }));
      // Tasks this runner was already working on before a reconnect stay with it.
      for (const tid of Array.isArray(m.running) ? m.running : []) {
        this.sql.exec(`UPDATE tasks SET runner = ?, orphan_at = NULL WHERE id = ? AND state = 'assigned'`, id, Number(tid));
      }
      if (group.startsWith('pool:')) {
        const providerPath = group.slice('pool:'.length);
        if (typeof m.bootId === 'string' && m.bootId) {
          this.sql.exec('DELETE FROM pool_boots WHERE id = ? AND provider = ?', m.bootId, providerPath);
        } else {
          this.sql.exec('DELETE FROM pool_boots WHERE id = (SELECT id FROM pool_boots WHERE provider = ? ORDER BY started_at ASC LIMIT 1)', providerPath);
        }
        this.sql.exec('DELETE FROM kv WHERE k = ?', `boot_backoff:${providerPath}`);
      } else {
        this.touchRunner();
      }
      await this.dispatch();
      return;
    }
    if (m.type === 'draining') {
      ws.serializeAttachment({ ...st, draining: true });
      try { ws.send(JSON.stringify({ type: 'drain_ack' })); } catch {}
      await this.dispatch();
      return;
    }
    if (m.type === 'result' && typeof m.id === 'number' && Number.isInteger(m.id)) {
      await this.result(m.id, m, row => row.runner === st.id || row.orphan_at != null);
    }
  }

  touchRunner(): void {
    this.sql.exec(`INSERT OR REPLACE INTO kv (k, v) VALUES ('runner_seen', ?)`, String(Date.now()));
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    const st = ws.deserializeAttachment() as RunnerAttachment | null;
    try { ws.close(1000, 'closing'); } catch {}
    if (!st?.authed || !st.id) return;
    if (!st.group) this.touchRunner();
    // Its tasks wait a little for it to come back (it reports them as running), then are re-offered.
    this.sql.exec(`UPDATE tasks SET orphan_at = ? WHERE runner = ? AND state = 'assigned'`, Date.now(), st.id);
    if (st.group?.startsWith('pool:')) await this.dispatch();
    else await this.schedule();
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    return this.webSocketClose(ws);
  }

  // ---------- GitHub Actions ----------
  async dispatchWorkflow(t: LoadedTask, path: string, p: GitHubActions): Promise<void> {
    const inst = await this.app.repoInstallation(p.repo);
    const { token } = await this.app.installationToken(inst, p.repo, undefined, { actions: 'write', metadata: 'read' });
    await this.app.request('POST', `/repos/${p.repo}/actions/workflows/${encodeURIComponent(p.workflow)}/dispatches`,
      { token, body: { ref: p.ref, inputs: { task_id: String(t.id) } } });
    this.save(t, { state: 'assigned', provider: path, runner: null, assigned_at: Date.now(), claimed_at: null, orphan_at: null });
  }

  bootingWorkers(path: string): number {
    return this.sql.exec<CountRow>('SELECT COUNT(*) AS n FROM pool_boots WHERE provider = ?', path).one().n;
  }

  notePoolDemand(path: string): number {
    const n = (this.poolDemandMap.get(path) || 0) + 1;
    this.poolDemandMap.set(path, n);
    return n;
  }

  isPoolBootBackedOff(path: string): boolean {
    const raw = this.sql.exec<KvRow>('SELECT v FROM kv WHERE k = ?', `boot_backoff:${path}`).toArray()[0]?.v;
    if (!raw) return false;
    try {
      const b = JSON.parse(raw) as PoolBootBackoff;
      return b.until > Date.now();
    } catch { return false; }
  }

  async dispatchPoolWorker(path: string, p: GitHubActions): Promise<void> {
    if (!p.pool) throw new Error(`provider ${path} is not configured with a warm pool`);
    const bootId = crypto.randomUUID();
    const inst = await this.app.repoInstallation(p.repo);
    const { token } = await this.app.installationToken(inst, p.repo, undefined, { actions: 'write', metadata: 'read' });
    await this.app.request('POST', `/repos/${p.repo}/actions/workflows/${encodeURIComponent(p.workflow)}/dispatches`, {
      token,
      body: {
        ref: p.ref,
        inputs: {
          mode: 'pool',
          pool_group: p.group,
          boot_id: bootId,
          idle_timeout: String(p.pool.idleTimeoutSec),
          max_runtime: String(p.pool.maxRuntimeSec),
        },
      },
    });
    this.sql.exec('INSERT INTO pool_boots (id, provider, started_at) VALUES (?, ?, ?)', bootId, path, Date.now());
  }

  /** Drains excess idle pool workers beyond minIdle (oldest first) so burst VMs exit immediately. */
  shrinkExcessPoolRunners(): void {
    const pools: GitHubActions<LoadedTask, FreeRunner>[] = [];
    const walk = (node: ProviderNode<LoadedTask>): void => {
      if (node instanceof GitHubActions && node.pool) pools.push(node as GitHubActions<LoadedTask, FreeRunner>);
      for (const c of node.children || []) walk(c);
    };
    walk(this.provider);
    for (const p of pools) {
      if (!p.pool) continue;
      const idle: ConnectedRunner[] = [];
      for (const r of this.runners(p.group)) {
        const busy = this.sql.exec<CountRow>(`SELECT COUNT(*) AS n FROM tasks WHERE state = 'assigned' AND runner = ?`, r.st.id).one().n;
        if (busy === 0) idle.push(r);
      }
      if (idle.length <= p.pool.minIdle) continue;
      idle.sort((a, b) => a.st.at - b.st.at);
      const excess = idle.slice(0, idle.length - p.pool.minIdle);
      for (const r of excess) {
        r.ws.serializeAttachment({ ...r.st, draining: true } satisfies AuthedRunnerAttachment);
        try { r.ws.send(JSON.stringify({ type: 'drain', reason: 'excess-idle' })); } catch {}
      }
    }
  }

  async claim(id: number): Promise<Response> {
    const t = this.load(this.row(id));
    if (!t || t.state !== 'assigned' || this.kindOf(t.provider) !== 'github-actions' || t.runner) return new Response('no such task', { status: 404 });
    if (t.claimed_at) return new Response('already claimed', { status: 409 }); // one run per dispatch
    const token = await this.tokenFor(t);
    this.save(t, { claimed_at: Date.now() });
    return Response.json({ task: this.taskBody(t), attempt: t.attempts, token });
  }

  // ---------- in-Worker reviews ----------
  async reviewInWorker(t: LoadedTask, path: string, p: InWorker): Promise<void> {
    this.save(t, { state: 'assigned', provider: path, runner: null, assigned_at: Date.now(), claimed_at: null, orphan_at: null });
    const attempt = t.attempts;
    const run = (async () => {
      let res: TaskExecutionResult;
      try {
        const token = await this.tokenFor(t);
        const gh = github({ token, api: this.cfg.api, userAgent: this.cfg.bot });
        const config = {
          bot: this.cfg.bot,
          botLogin: `${this.cfg.bot}[bot]`,
          command: this.cfg.command,
          authors: this.cfg.authors,
          api: this.cfg.api,
          via: 'worker',
          model: p.model,
        };
        const asText = (d: unknown): string => (typeof d === 'string' ? d : JSON.stringify(d));
        if (t.trigger === 'thread') {
          res = await runThreadTask({ ...this.taskBody(t), id: t.id }, {
            gh,
            config,
            attempt: `${t.id}.${attempt}`,
            produce: async ctx => {
              const diff = asText(await gh('GET', `/repos/${t.repo}/pulls/${t.pr}`, { accept: 'application/vnd.github.diff', raw: true })).slice(0, p.maxDiffBytes / 2);
              const file = await gh('GET', `/repos/${t.repo}/contents/${ctx.path.split('/').map(encodeURIComponent).join('/')}?ref=${ctx.pr.head.sha}`, { accept: 'application/vnd.github.raw', raw: true })
                .then(asText, () => null);
              return reviewWithModel<ThreadModelOutput>({
                env: this.modelEnv(),
                model: p.model,
                schema: THREAD_SCHEMA,
                prompt: buildThreadDiffPrompt({
                  bot: this.cfg.bot,
                  repo: t.repo,
                  pr: ctx.pr,
                  head: ctx.pr.head.sha,
                  path: ctx.path,
                  line: ctx.line,
                  thread: threadText(ctx),
                  file: file == null ? null : file.slice(0, p.maxDiffBytes / 2),
                  diff,
                }),
              });
            },
          });
        } else {
          res = await runReviewTask({ ...this.taskBody(t), id: t.id }, {
            gh,
            config,
            attempt: `${t.id}.${attempt}`,
            produce: async (pr, previous, repoConfig, linkedIssues) => {
              const rawDiff = asText(await gh('GET', `/repos/${t.repo}/pulls/${t.pr}`, { accept: 'application/vnd.github.diff', raw: true }));
              const filtered = filterDiff(rawDiff, repoConfig?.path_filters);
              if (repoConfig?.path_filters?.length && !filtered.includedFiles.length && filtered.excludedFiles.length) {
                return { skipped: 'all changed files excluded by path_filters', allExcluded: filtered.excludedFiles.length };
              }
              let diff = filtered.diff;
              const truncated = diff.length > p.maxDiffBytes;
              if (truncated) diff = diff.slice(0, p.maxDiffBytes);
              // What changed since the bot's previous review, only when that commit is still an ancestor of the head
              // (after a rebase, compare would diff from the old fork point instead).
              let since: string | null = null;
              let rewritten = false;
              let baseMerged = false;
              let sinceFilteredOut = false;
              if (previous?.lastSha && previous.lastSha !== pr.head.sha) {
                const url = `/repos/${t.repo}/compare/${previous.lastSha}...${pr.head.sha}`;
                const cmp = await gh<{ status?: string }>('GET', url).catch(() => null);
                rewritten = cmp?.status === 'diverged' || cmp?.status === 'behind'; // a failed call is only "not available"
                if (cmp?.status === 'ahead') {
                  // A merge of the base branch in between would bring the base's changes into that diff.
                  const mb = (sha: string): Promise<string | undefined> =>
                    gh<{ merge_base_commit?: { sha?: string } }>('GET', `/repos/${t.repo}/compare/${pr.base.sha}...${sha}`)
                      .then(c => c?.merge_base_commit?.sha, () => undefined);
                  const [oldBase, newBase] = await Promise.all([mb(previous.lastSha), mb(pr.head.sha)]);
                  if (oldBase && newBase && oldBase !== newBase) baseMerged = true;
                  else if (oldBase && newBase) {
                    const rawSince = await gh('GET', url, { accept: 'application/vnd.github.diff', raw: true }).then(asText, () => null);
                    if (rawSince != null) {
                      const fs = filterDiff(rawSince, repoConfig?.path_filters);
                      if (rawSince.trim() && !fs.diff.trim() && fs.excludedFiles.length) sinceFilteredOut = true;
                      else since = fs.diff;
                    }
                  }
                }
              }
              // Both diffs share one budget: the since-last diff gets what the full diff left, and the model is
              // told when it was cut (it is left out when nothing is left).
              let sinceCut = false;
              let sinceNote: string | null = baseMerged
                ? BASE_MERGED_NOTE
                : sinceFilteredOut
                  ? 'Changes since the last review only touched files excluded by path_filters.'
                  : null;
              if (since && since.length > p.maxDiffBytes - diff.length) {
                const room = p.maxDiffBytes - diff.length;
                if (room < 2048) { since = null; sinceNote = 'The diff since then did not fit in this prompt; judge earlier findings against the full diff.'; }
                else { since = since.slice(0, room); sinceCut = true; }
              }
              const prev = previousSection(previous, {
                head: pr.head.sha,
                sinceNote,
                rewritten,
                sinceDiff: since ? `the <since-last-review> block below${sinceCut ? ' (cut: only its start is shown, so a file missing from it may still have changed)' : ''}` : null,
              });
              const pathInstructions = formatPathInstructions(matchPathInstructions(repoConfig, filtered.includedFiles));
              const out = await reviewWithModel<ModelReviewOutput>({
                env: this.modelEnv(),
                model: p.model,
                prompt: buildDiffPrompt({
                  bot: this.cfg.bot,
                  repo: t.repo,
                  pr,
                  diff,
                  truncated,
                  previous: prev,
                  since,
                  pathInstructions,
                  linkedIssues: formatLinkedIssues(linkedIssues, t.repo),
                  excludedFiles: filtered.excludedFiles.length,
                }),
              });
              return { diff, ...out };
            },
          });
        }
      } catch (e) { res = { status: 'failed', reason: e instanceof Error ? e.message : String(e) }; }
      await this.result(t.id, { ...res, attempt }, row => row.provider === path);
    })();
    this.ctx.waitUntil(run);
  }

  // ---------- results ----------
  async result(id: number, m: ResultPayload, mayReport: (row: LoadedTask) => boolean): Promise<boolean> {
    const t = this.load(this.row(id));
    // Results carry the attempt they belong to: a late result from an attempt already given up on is ignored.
    if (!t || t.state !== 'assigned' || !mayReport(t) || Number(m.attempt) !== t.attempts) return false;
    if (m.status === 'done' || m.status === 'skipped') {
      if (m.status === 'done' && Array.isArray(m.resolve) && m.resolve.length) await this.resolveThreads(t, m.resolve.slice(0, 50));
      if (m.status === 'done' && this.cfg.diagrams && m.diagram && !['thread', 'control'].includes(t.trigger)) await this.publishTaskDiagram(t, m.diagram);
      if (t.again) {
        t.sched = {};
        this.save(t, { state: 'pending', again: 0, provider: null, runner: null, assigned_at: null, claimed_at: null, orphan_at: null });
      } else {
        this.save(t, {
          state: m.status,
          detail: String(m.reason || m.reviewId || '').slice(0, 300),
          verdict: m.status === 'done' ? String(m.verdict || '') || null : null,
          review_url: m.reviewUrl ? String(m.reviewUrl).slice(0, 300) : null,
        });
      }
    } else {
      this.failed(t, String(m.reason || 'failed'));
    }
    await this.dispatch();
    return true;
  }

  // ---------- Check Runs ----------
  // Auto reviews and re-runs have a Check "pr-review-bot" on their head: queued -> in_progress -> completed.
  // syncCheck brings the Check in line with the task row; calls for one task run one after another.
  syncCheckLater(id: number): void {
    if (this.cfg.check === 'off') return;
    const prev = this.checkChains.get(id) || Promise.resolve();
    const next = prev.then(() => this.syncCheck(id)).catch(e => this.notify(`could not update the Check of task ${id}: ${e instanceof Error ? e.message : String(e)}`, 'checks'));
    this.checkChains.set(id, next);
    next.finally(() => { if (this.checkChains.get(id) === next) this.checkChains.delete(id); });
    this.ctx.waitUntil(next);
  }

  async syncCheck(id: number): Promise<void> {
    const t = this.row(id);
    if (!t || !['auto', 'rerun'].includes(t.trigger) || !t.head_sha || t.check_state === 'completed') return;
    const stateMap: Record<string, string> = { pending: 'queued', assigned: 'in_progress', done: 'completed', skipped: 'completed', failed: 'completed' };
    const want = stateMap[t.state];
    if (!want || want === t.check_state) return;
    // A task skipped before any Check existed (e.g. its head was already reviewed) needs none.
    if (t.state === 'skipped' && !t.check_id) return;
    const inst = t.installation_id || await this.app.repoInstallation(t.repo);
    const { token } = await this.app.installationToken(inst, t.repo, undefined, { checks: 'write', metadata: 'read' });
    const now = new Date().toISOString();
    const body: Record<string, unknown> = { status: want };
    if (want === 'in_progress') body.started_at = now;
    if (want === 'completed') Object.assign(body, { completed_at: now, ...this.checkOutcome(t) });
    if (!t.check_id) {
      const c = await this.app.request<{ id: number }>('POST', `/repos/${t.repo}/check-runs`, { token, body: { name: CHECK_NAME, head_sha: t.head_sha, external_id: String(t.id), ...body } });
      this.sql.exec('UPDATE tasks SET check_id = ?, check_state = ? WHERE id = ?', c.id, want, t.id);
    } else {
      await this.app.request('PATCH', `/repos/${t.repo}/check-runs/${t.check_id}`, { token, body });
      this.sql.exec('UPDATE tasks SET check_state = ? WHERE id = ?', want, t.id);
    }
  }

  /** The completed Check: informational by default (only "No issues found" is a success); strict fails on blocking findings. */
  checkOutcome(t: TaskRow): CheckRunOutcome {
    const link = t.review_url ? `\n\n[The review](${t.review_url})` : '';
    if (t.state === 'failed') return { conclusion: 'neutral', output: { title: 'Review failed', summary: `The review could not be completed: ${t.detail || 'unknown error'}` } };
    if (t.state === 'skipped') return { conclusion: 'skipped', output: { title: 'Skipped', summary: String(t.detail || '') } };
    const strict = this.cfg.check === 'strict' || this.cfg.check === 'full';
    const v = t.verdict || 'blocking';
    const titles: Record<string, string> = { clean: 'No issues found', notes: 'Minor notes', blocking: 'Issues found' };
    const conclusion: CheckRunOutcome['conclusion'] = v === 'clean' ? 'success' : strict ? (v === 'blocking' ? 'failure' : 'success') : 'neutral';
    const title = titles[v] || titles.blocking!;
    return { conclusion, output: { title, summary: `${title} at ${(t.head_sha || '').slice(0, 7)}.${link}` } };
  }

  /**
   * Resolves review threads a runner judged settled. Resolving needs Contents: write, so only the Worker
   * holds such a token, briefly and for this repository; each thread is checked to be one the bot opened
   * on this very pull request first.
   */
  async resolveThreads(t: LoadedTask, ids: unknown[]): Promise<void> {
    try {
      const inst = t.installation_id || await this.app.repoInstallation(t.repo);
      const read = await this.app.installationToken(inst, t.repo, undefined, { ...READ_ONLY });
      const data = await this.app.graphql<ResolveNodesData>(read.token, `query($ids: [ID!]!) { nodes(ids: $ids) { ... on PullRequestReviewThread {
        id isResolved pullRequest { number repository { nameWithOwner } } comments(first: 1) { nodes { author { login } } } } } }`, { ids: ids.map(String) });
      const bot = this.cfg.bot.toLowerCase();
      const ok = (data.nodes || []).filter((n): n is NonNullable<typeof n> & { id: string } =>
        Boolean(
          n && n.id && !n.isResolved && n.pullRequest?.number === t.pr
          && n.pullRequest.repository?.nameWithOwner?.toLowerCase() === t.repo.toLowerCase()
          && [bot, bot + '[bot]'].includes(String(n.comments?.nodes?.[0]?.author?.login).toLowerCase()),
        ));
      if (!ok.length) return;
      const write = await this.app.installationToken(inst, t.repo, undefined, { contents: 'write', pull_requests: 'write', metadata: 'read' });
      for (const n of ok) {
        await this.app.graphql(write.token, 'mutation($id: ID!) { resolveReviewThread(input: { threadId: $id }) { thread { isResolved } } }', { id: n.id });
      }
    } catch (e) { this.notify(`could not resolve review threads on ${t.repo}#${t.pr}: ${e instanceof Error ? e.message : String(e)}`, 'resolve'); }
  }

  /**
   * Publishes runner-rendered PR diagram SVGs onto the repository's orphan asset branch and upserts a
   * sticky diagram comment. Only the Worker holds `contents: write`, briefly and for this repository.
   */
  async publishTaskDiagram(t: LoadedTask, diagram: unknown): Promise<void> {
    try {
      await publishDiagram({
        app: this.app,
        installationId: t.installation_id,
        repo: t.repo,
        pr: t.pr,
        branch: this.cfg.diagramBranch,
        bot: this.cfg.bot,
        api: this.cfg.api,
        diagram,
        expectedHead: t.head_sha || null,
      });
    } catch (e) {
      this.notify(`could not publish PR diagram on ${t.repo}#${t.pr}: ${e instanceof Error ? e.message : String(e)}`, `diagram:${t.repo}#${t.pr}`);
    }
  }

  failed(t: LoadedTask, reason: string): void {
    const attempts = t.attempts + 1;
    if (attempts >= MAX_ATTEMPTS) {
      this.save(t, { state: 'failed', attempts, detail: reason.slice(0, 300) });
      this.notify(`review of ${t.repo}#${t.pr} failed ${attempts} times, giving up: ${reason}`, `fail:${t.key}`);
      return;
    }
    this.provider.fail(t, t.provider || '');
    // Wait before the retry (30 s, then 2 min): a cause like a missing ref or a busy model often passes.
    const retryAt = Date.now() + (attempts === 1 ? 30 : 120) * 1000;
    this.save(t, {
      state: 'pending',
      attempts,
      provider: null,
      runner: null,
      assigned_at: null,
      claimed_at: null,
      orphan_at: null,
      retry_at: retryAt,
      detail: reason.slice(0, 300),
    });
  }

  // ---------- timers ----------
  async schedule(): Promise<void> {
    const busy = this.sql.exec<CountRow>(`SELECT COUNT(*) AS n FROM tasks WHERE state IN ('pending', 'assigned')`).one().n;
    const booting = this.sql.exec<CountRow>('SELECT COUNT(*) AS n FROM pool_boots').one().n;
    const want = Date.now() + (busy || booting ? TICK_MS : 24 * 3600 * 1000);
    const cur = await this.ctx.storage.getAlarm();
    if (!cur || cur > want) await this.ctx.storage.setAlarm(want);
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    for (const boot of this.sql.exec<PoolBootRow>('SELECT id, provider, started_at FROM pool_boots').toArray()) {
      const node = this.nodeAt(boot.provider);
      if (!(node instanceof GitHubActions) || !node.pool) {
        this.sql.exec('DELETE FROM pool_boots WHERE id = ?', boot.id);
        continue;
      }
      if (now - boot.started_at > node.pool.startupTimeoutSec * 1000) {
        this.sql.exec('DELETE FROM pool_boots WHERE id = ?', boot.id);
        const k = `boot_backoff:${boot.provider}`;
        let prevFails = 0;
        const raw = this.sql.exec<KvRow>('SELECT v FROM kv WHERE k = ?', k).toArray()[0]?.v;
        if (raw) { try { prevFails = (JSON.parse(raw) as PoolBootBackoff).fails || 0; } catch {} }
        const fails = prevFails + 1;
        const waitMs = Math.min(15 * 60 * 1000, 60 * 1000 * (2 ** (fails - 1)));
        this.sql.exec('INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)', k, JSON.stringify({ fails, until: now + waitMs } satisfies PoolBootBackoff));
        this.notify(`pool workflow for ${node.repo} did not connect within ${node.pool.startupTimeoutSec}s`, `pool-boot:${boot.provider}`);
      }
    }
    for (const r of this.sql.exec<TaskRow>(`SELECT * FROM tasks WHERE state = 'assigned'`).toArray()) {
      const t = this.load(r);
      if (!t) continue;
      const node = this.nodeAt(t.provider);
      const kind = node?.kind || null;
      if (!kind) { // its provider is gone from PROVIDER: start over with the current tree
        this.save(t, { state: 'pending', provider: null, runner: null, assigned_at: null, claimed_at: null, orphan_at: null });
        t.sched = {};
        this.save(t, {});
        continue;
      }
      if (now - (t.claimed_at || t.assigned_at || 0) > (node?.leaseMs || LEASE_MS)) this.failed(t, 'no result before the lease ran out');
      else if (kind === 'github-actions' && !t.runner && !t.claimed_at && now - (t.assigned_at || 0) > CLAIM_MS) this.failed(t, 'the workflow never claimed the task');
      else if ((kind === 'self-hosted' || (kind === 'github-actions' && !!t.runner)) && t.orphan_at && now - t.orphan_at > (kind === 'github-actions' ? POOL_ORPHAN_MS : ORPHAN_MS)) {
        // Not a failure of the review: offer it again (a cascade moves on if the runner stays away).
        this.save(t, { state: 'pending', provider: null, runner: null, assigned_at: null, claimed_at: null, orphan_at: null });
      }
    }
    const last = Number(this.sql.exec<KvRow>(`SELECT v FROM kv WHERE k = 'cleaned'`).toArray()[0]?.v || 0);
    if (now - last > 24 * 3600 * 1000) {
      this.sql.exec(`DELETE FROM tasks WHERE state IN ('done', 'skipped', 'failed') AND updated_at < ?`, now - KEEP_MS);
      this.sql.exec('DELETE FROM deliveries WHERE at < ?', now - 3 * 24 * 3600 * 1000);
      this.sql.exec(`DELETE FROM kv WHERE k LIKE 'notified:%' AND CAST(v AS INTEGER) < ?`, now - 2 * 3600 * 1000);
      this.sql.exec(`INSERT OR REPLACE INTO kv (k, v) VALUES ('cleaned', ?)`, String(now));
    }
    await this.dispatch();
  }

  /** Handles `@<bot> pause` / `@<bot> resume` immediately without queuing a review provider. */
  async handleControl(ev: HubEventPayload): Promise<TaskExecutionResult> {
    try {
      const inst = ev.installationId || await this.app.repoInstallation(ev.repo);
      const { token } = await this.app.installationToken(inst, ev.repo, undefined, { issues: 'write', pull_requests: 'write', metadata: 'read' });
      const gh = github({ token, api: this.cfg.api, userAgent: this.cfg.bot });
      const config = { bot: this.cfg.bot, botLogin: `${this.cfg.bot}[bot]`, command: this.cfg.command, api: this.cfg.api, authors: this.cfg.authors };
      const r = await runControlTask(ev, { gh, config });
      if (r.status === 'done' && r.paused) {
        const gone = this.sql.exec<IdRow>(`UPDATE tasks SET state = 'skipped', detail = 'paused', updated_at = ?
          WHERE repo = ? AND pr = ? AND trigger = 'auto' AND state = 'pending' RETURNING id`, Date.now(), ev.repo, ev.pr).toArray();
        for (const g of gone) this.syncCheckLater(g.id);
      } else if (r.status === 'skipped' && ev.commentId) {
        // Remember permanently skipped control comments (e.g. non-writer) so reconciliation does not re-check them every 15 min.
        this.sql.exec('INSERT OR IGNORE INTO deliveries (delivery, at) VALUES (?, ?)', `control-skip:${ev.repo}:${ev.commentId}`, Date.now());
      }
      return r;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      this.notify(`handling ${ev.trigger} on ${ev.repo}#${ev.pr} failed: ${msg}`, `control:${ev.repo}:${ev.commentId}`);
      return { status: 'failed', reason: msg };
    }
  }

  // ---------- reconciliation ----------
  // Open, non-draft PRs (by REVIEW_AUTHORS when set) whose head has no review by the bot, and review
  // commands of the last day the bot has not answered with a review since.
  async reconcile(): Promise<number> {
    const since = Date.now() - 24 * 3600 * 1000;
    const bot = this.cfg.bot.toLowerCase();
    const isBot = (login?: string | null): boolean => {
      const l = String(login || '').toLowerCase();
      return l === bot || l === `${bot}[bot]`;
    };
    let created = 0;
    const installs = await this.app.request<InstallationSummary[]>('GET', '/app/installations?per_page=100');
    for (const inst of installs) {
      if (inst.suspended_at) continue;
      try { created += await this.reconcileInstallation(inst, { since, isBot }); }
      catch (e) { this.notify(`reconciliation of ${inst.account?.login} failed: ${e instanceof Error ? e.message : String(e)}`, 'reconcile:' + inst.id); }
    }
    const stuck = this.sql.exec<CountRow>(`SELECT COUNT(*) AS n FROM tasks WHERE state = 'pending' AND pending_since < ?`, Date.now() - 2 * 3600 * 1000).one().n;
    if (stuck) this.notify(`${stuck} review tasks have been waiting for over 2 hours`, 'stuck');
    await this.dispatch();
    return created;
  }

  async reconcileInstallation(
    inst: InstallationSummary,
    { since, isBot }: { since: number; isBot: (login?: string | null) => boolean },
  ): Promise<number> {
    let created = 0;
    const { token } = await this.app.installationToken(inst.id, undefined, undefined, { ...READ_ONLY });
    const owner = inst.account.login;
    const scope = inst.account.type === 'Organization' ? `org:${owner}` : `user:${owner}`;
    const queries = this.cfg.authors.length ? this.cfg.authors.map(a => `author:${a}`) : [''];
    for (const q of queries) {
      const prs: Array<ReconcileSearchPr | null> = [];
      for (let page = 0, after: string | null = null; page < 10; page++) { // most recently updated first, up to 500
        const data: ReconcileSearchData = await this.app.graphql<ReconcileSearchData>(token, RECONCILE_QUERY, {
          q: `is:pr is:open draft:false archived:false sort:updated-desc ${scope} ${q}`.trim(),
          after,
        });
        prs.push(...data.search.nodes);
        if (!data.search.pageInfo?.hasNextPage) break;
        after = data.search.pageInfo.endCursor;
      }
      for (const pr of prs) {
        if (!pr?.repository) continue;
        const repo = pr.repository.nameWithOwner;
        const repoPrivate = typeof pr.repository.isPrivate === 'boolean' ? pr.repository.isPrivate : undefined;
        // A thread reply is a review with an empty body on GitHub; only real reviews count.
        const reviews = pr.reviews.nodes.filter(r => isBot(r.author?.login) && String(r.body || '').trim());
        const validComments = pr.comments.nodes.filter((c): c is NonNullable<typeof c> => c !== null);
        const latestMarker = lastPauseMarkerInfo(validComments, isBot);
        let paused = latestMarker?.paused === true;
        const controls: Array<{ c: NonNullable<ReconcileSearchPr['comments']['nodes'][number]>; cmd: 'pause' | 'resume' }> = [];
        for (const c of validComments) {
          if (isBot(c.author?.login) || Date.parse(c.createdAt) < since) continue;
          const cmd = parseCommand(c.body, this.cfg.bot);
          if (cmd === 'review') {
            if (reviews.some(r => Date.parse(r.submittedAt) > Date.parse(c.createdAt))) continue;
            if (this.upsertTask({ repo, ...(repoPrivate !== undefined ? { repoPrivate } : {}), pr: pr.number, trigger: 'command', commentId: c.databaseId, installationId: inst.id, source: 'reconcile' })) created++;
          } else if (cmd === 'pause' || cmd === 'resume') {
            controls.push({ c, cmd });
          }
        }
        // Only act on the newest unhandled control command (by monotonic comment id); never replay an older pause/resume past a newer one.
        controls.sort((a, b) => (Number(b.c.databaseId) - Number(a.c.databaseId)) || (Date.parse(b.c.createdAt) - Date.parse(a.c.createdAt)));
        for (const { c, cmd } of controls) {
          if (controlHandledInComments(validComments, c.databaseId, isBot)) break;
          if (isControlSuperseded(c, latestMarker)) break;
          if (this.sql.exec('SELECT 1 FROM deliveries WHERE delivery = ?', `control-skip:${repo}:${c.databaseId}`).toArray().length) continue;
          const r = await this.handleControl({ trigger: cmd, repo, pr: pr.number, commentId: c.databaseId, installationId: inst.id });
          if (r?.status === 'done') { paused = !!r.paused; break; }
          if (r?.status === 'failed' || /superseded|already handled/.test(String(r?.reason || ''))) break;
        }
        // Search's author: qualifier also matches PRs an agent opened for that user, so check the real
        // author before an auto review (commands above work on any PR). GraphQL drops a bot's "[bot]".
        const authorOk = !this.cfg.authors.length || graphqlAuthorAllowed(this.cfg.authors, pr.author?.login);
        if (authorOk && !paused && !reviews.some(r => r.commit?.oid === pr.headRefOid)) {
          if (this.upsertTask({ repo, ...(repoPrivate !== undefined ? { repoPrivate } : {}), pr: pr.number, headSha: pr.headRefOid, trigger: 'auto', installationId: inst.id, source: 'reconcile' })) created++;
        }
        // Replies in the bot's open threads that the bot has not answered (the reply is the thread's last word).
        for (const th of pr.reviewThreads?.nodes || []) {
          const last = th.latest.nodes[0];
          const opening = th.opening.nodes[0];
          if (th.isResolved || !isBot(opening?.author?.login) || !last || isBot(last.author?.login) || Date.parse(last.createdAt) < since) continue;
          if (this.upsertTask({ repo, ...(repoPrivate !== undefined ? { repoPrivate } : {}), pr: pr.number, trigger: 'thread', commentId: last.databaseId, rootId: opening?.databaseId, installationId: inst.id, source: 'reconcile' })) created++;
        }
      }
    }
    return created;
  }

  status(): {
    counts: Record<string, number>;
    runners: Array<{ id: string; name: string; capacity: number; since: number; group?: string; draining?: boolean }>;
    booting: PoolBootRow[];
    recent: RecentTaskRow[];
  } {
    const counts = Object.fromEntries(this.sql.exec<StateCountRow>('SELECT state, COUNT(*) AS n FROM tasks GROUP BY state').toArray().map(r => [r.state, r.n]));
    const recent = this.sql.exec<RecentTaskRow>('SELECT id, repo, pr, head_sha, trigger, state, provider, attempts, detail, updated_at FROM tasks ORDER BY updated_at DESC LIMIT 20').toArray();
    const booting = this.sql.exec<PoolBootRow>('SELECT id, provider, started_at FROM pool_boots ORDER BY started_at').toArray();
    return {
      counts,
      runners: this.runners(undefined, true).map(r => ({
        id: r.st.id,
        name: r.st.name,
        capacity: r.st.capacity,
        since: r.st.at,
        ...(r.st.group ? { group: r.st.group } : {}),
        ...(r.st.draining ? { draining: true } : {}),
      })),
      booting,
      recent,
    };
  }

  // ---------- notifications ----------
  /** With a key, the same problem is reported at most once an hour. */
  notify(text: string, key?: string): void {
    if (key) {
      const k = 'notified:' + key;
      const last = Number(this.sql.exec<KvRow>('SELECT v FROM kv WHERE k = ?', k).toArray()[0]?.v || 0);
      if (Date.now() - last < 3600 * 1000) return;
      this.sql.exec('INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)', k, String(Date.now()));
    }
    const msg = `${this.cfg.bot}: ${text}`;
    console.log('NOTIFY', msg);
    for (const r of this.runners('')) { try { r.ws.send(JSON.stringify({ type: 'notify', text: msg })); } catch {} }
    if (this.cfg.notifyWebhook) {
      this.ctx.waitUntil(fetch(this.cfg.notifyWebhook, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ text: msg }) }).catch(() => {}));
    }
  }
}

const RECONCILE_QUERY = `query($q: String!, $after: String) {
  search(query: $q, type: ISSUE, first: 50, after: $after) {
    pageInfo { hasNextPage endCursor }
    nodes { ... on PullRequest {
      number headRefOid author { login } repository { nameWithOwner isPrivate }
      reviews(last: 50) { nodes { author { login } commit { oid } submittedAt body } }
      comments(last: 30) { nodes { databaseId body createdAt author { login } } }
      reviewThreads(last: 50) { nodes { isResolved opening: comments(first: 1) { nodes { databaseId author { login } } } latest: comments(last: 1) { nodes { databaseId createdAt author { login } } } } }
    } }
  }
}`;
