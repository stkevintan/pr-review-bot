import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import {
  adminAuthSource,
  adminGitHubUsers,
  adminSecret,
  canRouteAdmin,
  createOAuthSessionCookieValue,
  createSessionCookieValue,
  deriveCsrfToken,
  handleAdmin,
  isAdminEnabled,
  isGitHubOAuthEnabled,
  secretStatus,
  verifyOAuthSessionCookieValue,
  verifySessionCookieValue,
  type AdminHubState,
} from '../worker/src/admin.ts';
import {
  AI_BASE_URL_KEYS,
  AI_SECRET_KEYS,
  envDefaultsSnapshot,
  mergeValidatedOverrides,
  parseAdminUserLogins,
  sanitizeStoredOverrides,
  settings,
  validateAdminUsers,
  validateAiBaseUrl,
  validateAiSecretValue,
  validateNotifyWebhook,
  validateProviderJson,
  validateReviewAuthors,
  type AiBaseUrlKey,
  type AiSecretKey,
  type RuntimeSettingsOverrides,
  type WorkerEnvVars,
} from '../worker/src/util.ts';
import {
  AI_PROVIDER_SPECS,
  aiSecretStatus,
  assertBaseUrlOverridesHaveKeys,
  buildEffectiveModelEnv,
  decryptAiSecret,
  decryptAiSecretsMap,
  encryptAiSecret,
  sanitizeEncryptedAiSecretsMap,
  type EncryptedSecretEnvelope,
} from '../worker/src/secrets.ts';
import { eventTask } from '../worker/src/events.ts';

function sampleHubState(
  overrides: RuntimeSettingsOverrides = {},
  env: WorkerEnvVars = {},
  aiEnvelopes: Partial<Record<AiSecretKey, EncryptedSecretEnvelope>> = {},
  aiUnreadable: readonly AiSecretKey[] = [],
): AdminHubState {
  const defaults = envDefaultsSnapshot(env);
  const eff = settings({ BOT_SLUG: 'sayu-bot', GITHUB_APP_ID: '12345', ...env }, overrides);
  return {
    status: {
      counts: { done: 5, pending: 1, failed: 0 },
      runners: [{ id: 'r1', name: 'devbox1', capacity: 2, since: 1700000000000 }],
      booting: [],
      recent: [{
        id: 42,
        repo: 'litecr/litecr',
        pr: 26,
        head_sha: '90f86fc9dbc69f65',
        trigger: 'auto',
        state: 'done',
        provider: 'p.0',
        attempts: 1,
        detail: 'clean <script>alert(1)</script>',
        updated_at: 1700000100000,
      }],
    },
    config: {
      effective: {
        CHECK: eff.check,
        REVIEW_AUTHORS: eff.authors.join(', '),
        DIAGRAMS: eff.diagrams ? 'on' : 'off',
        DIAGRAM_BRANCH: eff.diagramBranch,
        ADMIN_USERS: eff.adminUsers.join(', '),
        PROVIDER: eff.provider,
        NOTIFY_WEBHOOK: eff.notifyWebhook,
        ANTHROPIC_BASE_URL: overrides.ANTHROPIC_BASE_URL ?? defaults.ANTHROPIC_BASE_URL,
        OPENAI_BASE_URL: overrides.OPENAI_BASE_URL ?? defaults.OPENAI_BASE_URL,
        GOOGLE_BASE_URL: overrides.GOOGLE_BASE_URL ?? defaults.GOOGLE_BASE_URL,
        MODEL_BASE_URL: overrides.MODEL_BASE_URL ?? defaults.MODEL_BASE_URL,
      },
      envDefaults: defaults,
      overrides,
      readonly: {
        botSlug: eff.bot,
        appId: eff.appId,
        githubApi: eff.api,
        oauthClientId: (env.GITHUB_OAUTH_CLIENT_ID || '').trim(),
      },
    },
    aiSecrets: aiSecretStatus(env, aiEnvelopes, aiUnreadable),
  };
}

function createFakeHub(
  env: WorkerEnvVars,
  init?: {
    overrides?: RuntimeSettingsOverrides;
    aiUnreadable?: AiSecretKey[];
  },
) {
  let overrides: RuntimeSettingsOverrides = { ...(init?.overrides || {}) };
  let aiEnvelopes: Partial<Record<AiSecretKey, EncryptedSecretEnvelope>> = {};
  let aiValues: Partial<Record<AiSecretKey, string>> = {};
  let aiUnreadable: AiSecretKey[] = [...(init?.aiUnreadable || [])];
  let reconcileCalls = 0;
  return {
    get overrides() { return overrides; },
    get aiEnvelopes() { return aiEnvelopes; },
    get aiValues() { return aiValues; },
    get reconcileCalls() { return reconcileCalls; },
    async fetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(req.url);
      if (url.pathname === '/admin/auth-config' && req.method === 'GET') {
        const hasOverride = Object.prototype.hasOwnProperty.call(overrides, 'ADMIN_USERS');
        return Response.json({
          hasOverride,
          adminUsers: parseAdminUserLogins(hasOverride ? overrides.ADMIN_USERS : env.ADMIN_USERS),
        });
      }
      if (url.pathname === '/admin/state' && req.method === 'GET') {
        return Response.json(sampleHubState(overrides, env, aiEnvelopes, aiUnreadable));
      }
      if (url.pathname === '/admin/settings' && req.method === 'POST') {
        const body = await req.json() as { reset?: boolean; patch?: Record<string, unknown>; actorLogin?: unknown };
        const actor = typeof body.actorLogin === 'string' ? body.actorLogin.trim().toLowerCase() : '';
        try {
          const patch = body.patch || {};
          const next = body.reset ? {} : mergeValidatedOverrides(overrides, patch, env);
          if (!body.reset) {
            const touchedBaseUrls = AI_BASE_URL_KEYS.filter(k => Object.prototype.hasOwnProperty.call(patch, k));
            assertBaseUrlOverridesHaveKeys(next, aiValues, touchedBaseUrls);
          }
          if (actor) {
            const hasOverride = Object.prototype.hasOwnProperty.call(next, 'ADMIN_USERS');
            const nextUsers = parseAdminUserLogins(hasOverride ? next.ADMIN_USERS : env.ADMIN_USERS);
            if (!nextUsers.includes(actor)) {
              const action = body.reset ? 'resetting ADMIN_USERS to env defaults' : 'removing your own GitHub account';
              return Response.json(
                { error: `Cannot complete ${action}: @${actor} would lose GitHub OAuth access.` },
                { status: 400 },
              );
            }
          }
          overrides = next;
          if (body.reset) {
            aiEnvelopes = {};
            aiValues = {};
            aiUnreadable = [];
          }
          return Response.json({
            ok: true,
            config: sampleHubState(overrides, env, aiEnvelopes, aiUnreadable).config,
            aiSecrets: aiSecretStatus(env, aiEnvelopes, aiUnreadable),
          });
        } catch (err) {
          return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 400 });
        }
      }
      if (url.pathname === '/admin/ai-secrets' && req.method === 'POST') {
        const body = await req.json() as { keys?: Record<string, unknown>; baseUrls?: Record<string, unknown> };
        try {
          const validatedBaseUrls: Record<string, string> = {};
          if (body.baseUrls && typeof body.baseUrls === 'object') {
            for (const [k, v] of Object.entries(body.baseUrls)) {
              if (!(AI_BASE_URL_KEYS as readonly string[]).includes(k)) {
                throw new Error(`Unknown AI base URL key "${k}"`);
              }
              validatedBaseUrls[k] = validateAiBaseUrl(k as AiBaseUrlKey, v);
            }
          }
          const clearedKeys = new Set<AiSecretKey>();
          const encryptedUpdates = new Map<AiSecretKey, { valid: string; envelope: EncryptedSecretEnvelope }>();
          if (body.keys && typeof body.keys === 'object') {
            for (const [k, raw] of Object.entries(body.keys)) {
              if (!(AI_SECRET_KEYS as readonly string[]).includes(k)) {
                throw new Error(`Unknown AI secret key "${k}"`);
              }
              const keyName = k as AiSecretKey;
              if (raw === null) {
                clearedKeys.add(keyName);
              } else {
                const validated = validateAiSecretValue(keyName, raw);
                encryptedUpdates.set(keyName, { valid: validated, envelope: await encryptAiSecret(env, keyName, validated) });
              }
            }
          }

          const nextEnvelopes: Partial<Record<AiSecretKey, EncryptedSecretEnvelope>> = { ...aiEnvelopes };
          const nextValues: Partial<Record<AiSecretKey, string>> = { ...aiValues };
          const nextUnreadable = new Set<AiSecretKey>(aiUnreadable);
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

          const baseOverrides: RuntimeSettingsOverrides = { ...overrides };
          for (const keyName of clearedKeys) {
            const spec = AI_PROVIDER_SPECS.find(s => s.keyName === keyName);
            if (
              spec &&
              !Object.prototype.hasOwnProperty.call(validatedBaseUrls, spec.baseUrlKey) &&
              Object.prototype.hasOwnProperty.call(baseOverrides, spec.baseUrlKey)
            ) {
              delete baseOverrides[spec.baseUrlKey];
            }
          }
          const nextOverrides = Object.keys(validatedBaseUrls).length > 0
            ? mergeValidatedOverrides(baseOverrides, validatedBaseUrls, env)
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

          aiEnvelopes = nextEnvelopes;
          aiValues = nextValues;
          aiUnreadable = [...nextUnreadable];
          overrides = nextOverrides;
          return Response.json({
            ok: true,
            config: sampleHubState(overrides, env, aiEnvelopes, aiUnreadable).config,
            aiSecrets: aiSecretStatus(env, aiEnvelopes, aiUnreadable),
          });
        } catch (err) {
          return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 400 });
        }
      }
      if (url.pathname === '/reconcile' && req.method === 'POST') {
        reconcileCalls++;
        return Response.json({ created: 2 });
      }
      return new Response('not found', { status: 404 });
    },
  };
}

test('isAdminEnabled and adminAuthSource enforce fail-closed token gating', () => {
  assert.equal(isAdminEnabled({}), false);
  assert.equal(adminAuthSource({}), 'none');
  assert.equal(isAdminEnabled({ RUNNER_TOKEN: '   ' }), false);

  assert.equal(isAdminEnabled({ RUNNER_TOKEN: 'rt-secret' }), true);
  assert.equal(adminSecret({ RUNNER_TOKEN: 'rt-secret' }), 'rt-secret');
  assert.equal(adminAuthSource({ RUNNER_TOKEN: 'rt-secret' }), 'RUNNER_TOKEN');

  assert.equal(adminSecret({ RUNNER_TOKEN: 'rt-secret', ADMIN_TOKEN: 'adm-secret' }), 'adm-secret');
  assert.equal(adminAuthSource({ RUNNER_TOKEN: 'rt-secret', ADMIN_TOKEN: 'adm-secret' }), 'ADMIN_TOKEN');

  assert.equal(isAdminEnabled({ RUNNER_TOKEN: 'rt-secret', ADMIN_ENABLED: 'off' }), false);
  assert.equal(isAdminEnabled({ ADMIN_TOKEN: 'adm-secret', ADMIN_ENABLED: 'OFF' }), false);
});

test('secretStatus reports only root Worker secrets as booleans and never leaks values', () => {
  const env: WorkerEnvVars = {
    GITHUB_APP_PRIVATE_KEY: 'SUPER_SECRET_PEM',
    RUNNER_TOKEN: 'SUPER_SECRET_RUNNER',
    ANTHROPIC_API_KEY: 'sk-ant-secret-value',
    GITHUB_OAUTH_CLIENT_ID: 'Iv23-non-secret',
  };
  const items = secretStatus(env);
  const serialized = JSON.stringify(items);
  assert.ok(!serialized.includes('SUPER_SECRET'));
  assert.ok(!serialized.includes('sk-ant-secret-value'));
  assert.deepEqual(
    items.map(i => i.name),
    ['GITHUB_APP_PRIVATE_KEY', 'GITHUB_WEBHOOK_SECRET', 'RUNNER_TOKEN', 'ADMIN_TOKEN', 'GITHUB_OAUTH_CLIENT_SECRET'],
  );
  assert.equal(items.find(i => i.name === 'GITHUB_APP_PRIVATE_KEY')?.configured, true);
  assert.equal(items.find(i => i.name === 'GITHUB_WEBHOOK_SECRET')?.configured, false);

  const aiItems = aiSecretStatus(env, {});
  const aiSerialized = JSON.stringify(aiItems);
  assert.ok(!aiSerialized.includes('sk-ant-secret-value'));
  assert.equal(aiItems.find(i => i.keyName === 'ANTHROPIC_API_KEY')?.source, 'env');
  assert.equal(aiItems.find(i => i.keyName === 'OPENAI_API_KEY')?.source, 'none');
});

test('session cookie HMAC verification detects expiry, tampering, and secret rotation', async () => {
  const now = 1_700_000_000;
  const created = await createSessionCookieValue('secret-1', now);
  const ok = await verifySessionCookieValue(created.value, 'secret-1', now + 60);
  assert.ok(ok);
  assert.equal(ok.nonce, created.nonce);

  assert.equal(await verifySessionCookieValue(created.value, 'secret-2', now + 60), null, 'secret rotation invalidates cookie');
  assert.equal(await verifySessionCookieValue(created.value, 'secret-1', created.exp + 1), null, 'expired cookie rejected');
  assert.equal(await verifySessionCookieValue(created.value.slice(0, -1) + (created.value.endsWith('0') ? '1' : '0'), 'secret-1', now + 60), null, 'tampered signature rejected');
  assert.equal(await verifySessionCookieValue('malformed', 'secret-1', now + 60), null);
});

test('validators enforce strict bounds on authors, webhooks, and provider JSON', () => {
  assert.equal(validateReviewAuthors('Alice, bob, alice, dependabot[bot]'), 'alice, bob, dependabot[bot]');
  assert.equal(validateReviewAuthors(''), '');
  assert.throws(() => validateReviewAuthors('bad/user'));
  assert.throws(() => validateReviewAuthors('-leading'));

  assert.equal(validateNotifyWebhook(''), '');
  assert.equal(validateNotifyWebhook('https://hooks.slack.com/services/T00/B00/XXX'), 'https://hooks.slack.com/services/T00/B00/XXX');
  assert.throws(() => validateNotifyWebhook('http://hooks.example.com/notify'), /https:\/\//);
  assert.throws(() => validateNotifyWebhook('https://127.0.0.1/hook'), /localhost|private/);
  assert.throws(() => validateNotifyWebhook('https://169.254.169.254/latest/meta-data'), /localhost|private/);
  assert.throws(() => validateNotifyWebhook('https://localhost/hook'), /localhost|private/);
  assert.throws(() => validateNotifyWebhook('https://[::ffff:127.0.0.1]/hook'), /localhost|private/);
  assert.throws(() => validateNotifyWebhook('https://[fc00::1]/hook'), /localhost|private/);
  assert.throws(() => validateNotifyWebhook('https://[fd12::1]/hook'), /localhost|private/);
  assert.throws(() => validateNotifyWebhook('https://[fe80::1]/hook'), /localhost|private/);
  // Normal public domains starting with fc/fd must NOT be treated as IPv6 ULA literals
  assert.equal(validateNotifyWebhook('https://fcm.googleapis.com/fcm/send'), 'https://fcm.googleapis.com/fcm/send');
  assert.equal(validateNotifyWebhook('https://fdroid.example.com/hook'), 'https://fdroid.example.com/hook');

  assert.equal(validateProviderJson('{"type": "worker", "maxConcurrency": 2}'), '{"type":"worker","maxConcurrency":2}');
  assert.equal(
    validateProviderJson('{"type":"cascade","after":120,"providers":[{"type":"self-hosted"},{"type":"github-actions","repo":"litecr/runner","pool":true,"visibility":"public"}]}'),
    '{"type":"cascade","after":120,"providers":[{"type":"self-hosted"},{"type":"github-actions","repo":"litecr/runner","pool":true,"visibility":"public"}]}',
  );
  assert.throws(() => validateProviderJson('{bad json'));
  assert.throws(() => validateProviderJson('{"type":"unknown"}'));
  assert.throws(() => validateProviderJson('{"type":"github-actions"}'), /repo/);
  assert.throws(() => validateProviderJson('{"type":"github-actions","repo":"../bad"}'), /repo/);
  assert.throws(() => validateProviderJson('{"type":"cascade","providers":[]}'), /1 to 16/);
  assert.throws(() => validateProviderJson('{"type":"worker","visibility":"internal"}'), /visibility/);
});

test('mergeValidatedOverrides drops fields equal to env defaults and settings() applies live overrides', () => {
  const env: WorkerEnvVars = {
    BOT_SLUG: 'sayu-bot',
    CHECK: 'info',
    REVIEW_AUTHORS: 'alice',
    DIAGRAMS: 'off',
    DIAGRAM_BRANCH: 'pr-review-bot-assets',
    PROVIDER: '{"type":"worker"}',
    NOTIFY_WEBHOOK: '',
  };

  const merged = mergeValidatedOverrides({}, {
    CHECK: 'full',
    REVIEW_AUTHORS: 'alice', // matches env default -> not stored as override
    DIAGRAMS: 'on',
    PROVIDER: '{\n  "type": "worker"\n}', // matches normalized env default -> not stored
    NOTIFY_WEBHOOK: 'https://hooks.example.com/notify',
  }, env);
  assert.deepEqual(merged, {
    CHECK: 'full',
    DIAGRAMS: 'on',
    NOTIFY_WEBHOOK: 'https://hooks.example.com/notify',
  });

  const eff = settings(env, merged);
  assert.equal(eff.check, 'full');
  assert.deepEqual(eff.authors, ['alice']);
  assert.equal(eff.diagrams, true);
  assert.equal(eff.notifyWebhook, 'https://hooks.example.com/notify');

  // Explicit empty REVIEW_AUTHORS overrides non-empty env default
  const openToAll = mergeValidatedOverrides(merged, { REVIEW_AUTHORS: '' }, env);
  assert.equal(openToAll.REVIEW_AUTHORS, '');
  assert.deepEqual(settings(env, openToAll).authors, []);

  // Setting back to env default or null clears the override
  const cleared = mergeValidatedOverrides(openToAll, { CHECK: 'info', REVIEW_AUTHORS: null }, env);
  assert.equal(cleared.CHECK, undefined);
  assert.equal(cleared.REVIEW_AUTHORS, undefined);

  // sanitizeStoredOverrides ignores corrupted entries instead of throwing
  assert.deepEqual(sanitizeStoredOverrides({ CHECK: 'strict', PROVIDER: '{broken', NOTIFY_WEBHOOK: 'http://bad' }), { CHECK: 'strict' });
  assert.deepEqual(
    sanitizeStoredOverrides({ NOTIFY_WEBHOOK: 'https://fcm.googleapis.com/hook' }),
    { NOTIFY_WEBHOOK: 'https://fcm.googleapis.com/hook' },
  );
});

test('mergeValidatedOverrides allows saving other fields when unchanged env defaults fail strict validators', () => {
  const legacyEnv: WorkerEnvVars = {
    BOT_SLUG: 'sayu-bot',
    CHECK: 'info',
    REVIEW_AUTHORS: 'alice_acme',
    DIAGRAMS: 'off',
    DIAGRAM_BRANCH: 'pr-review-bot-assets',
    PROVIDER: '{"type":"worker","maxConcurrency":32}',
    NOTIFY_WEBHOOK: 'http://internal/hook',
  };

  // Full form submission with only CHECK changed must succeed and store only CHECK
  const merged = mergeValidatedOverrides({}, {
    CHECK: 'full',
    REVIEW_AUTHORS: 'alice_acme',
    DIAGRAMS: 'off',
    DIAGRAM_BRANCH: 'pr-review-bot-assets',
    PROVIDER: '{\n  "type": "worker",\n  "maxConcurrency": 32\n}',
    NOTIFY_WEBHOOK: 'http://internal/hook',
  }, legacyEnv);
  assert.deepEqual(merged, { CHECK: 'full' });

  // Modifying a legacy field to a different invalid value still fails validation
  assert.throws(() => mergeValidatedOverrides(merged, {
    NOTIFY_WEBHOOK: 'http://other-internal/hook',
  }, legacyEnv), /https/);
});

test('eventTask supports deferred author filtering for live Hub overrides without breaking default behavior', () => {
  const payload = {
    action: 'opened',
    pull_request: { number: 7, state: 'open', draft: false, user: { login: 'Bob' }, head: { sha: 'abc123' } },
    repository: { full_name: 'litecr/litecr', private: false },
    installation: { id: 99 },
  };
  const cfg = { authors: ['alice'], appId: '1', bot: 'sayu-bot' };
  assert.equal(eventTask('pull_request', payload, cfg), null);
  const deferred = eventTask('pull_request', payload, cfg, { deferAuthorFilter: true });
  assert.ok(deferred);
  assert.equal(deferred.prAuthor, 'Bob');
  assert.equal(deferred.trigger, 'auto');
});

test('handleAdmin end-to-end auth, CSRF, settings update, reconcile, reset, and logout', async () => {
  const env: WorkerEnvVars = {
    BOT_SLUG: 'sayu-bot',
    GITHUB_APP_ID: '12345',
    RUNNER_TOKEN: 'runner-secret-xyz',
    ADMIN_TOKEN: 'admin-secret-999',
    ANTHROPIC_API_KEY: 'sk-ant-do-not-leak',
    CHECK: 'info',
  };
  const fakeHub = createFakeHub(env);

  // Disabled when no token
  const disabled = await handleAdmin(new Request('https://bot.example.com/admin'), {}, fakeHub);
  assert.equal(disabled.status, 404);

  // Unauthenticated GET /admin shows login page; API returns 401
  const loginPage = await handleAdmin(new Request('https://bot.example.com/admin'), env, fakeHub);
  assert.equal(loginPage.status, 200);
  const loginHtml = await loginPage.text();
  assert.match(loginHtml, /LiteCR — Sign In/);
  assert.equal(loginPage.headers.get('cache-control'), 'no-store');
  assert.equal(loginPage.headers.get('x-frame-options'), 'DENY');

  const unauthApi = await handleAdmin(new Request('https://bot.example.com/admin/api/state'), env, fakeHub);
  assert.equal(unauthApi.status, 401);

  // Cross-origin login blocked
  const crossLogin = await handleAdmin(new Request('https://bot.example.com/admin/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://evil.example' },
    body: new URLSearchParams({ token: 'admin-secret-999' }),
  }), env, fakeHub);
  assert.equal(crossLogin.status, 403);

  // Wrong token rejected (including RUNNER_TOKEN when ADMIN_TOKEN is set)
  const badLogin = await handleAdmin(new Request('https://bot.example.com/admin/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://bot.example.com' },
    body: new URLSearchParams({ token: 'runner-secret-xyz' }),
  }), env, fakeHub);
  assert.equal(badLogin.status, 401);

  // Valid login sets HttpOnly Secure SameSite=Lax cookie
  const goodLogin = await handleAdmin(new Request('https://bot.example.com/admin/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://bot.example.com' },
    body: new URLSearchParams({ token: 'admin-secret-999' }),
  }), env, fakeHub);
  assert.equal(goodLogin.status, 303);
  assert.equal(goodLogin.headers.get('location'), '/admin');
  const setCookie = goodLogin.headers.get('set-cookie') || '';
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Lax/);
  assert.match(setCookie, /Path=\/admin/);
  const cookiePair = setCookie.split(';')[0]!;
  const cookieVal = cookiePair.slice('litecr_admin_session='.length);
  const verified = await verifySessionCookieValue(cookieVal, 'admin-secret-999');
  assert.ok(verified);
  const csrf = await deriveCsrfToken('admin-secret-999', verified.nonce);

  // Authenticated GET /admin renders dashboard without leaking secrets or unescaped script tags
  const dashRes = await handleAdmin(new Request('https://bot.example.com/admin', {
    headers: { cookie: cookiePair },
  }), env, fakeHub);
  assert.equal(dashRes.status, 200);
  const dashHtml = await dashRes.text();
  assert.ok(dashHtml.includes('Review Behavior'));
  assert.ok(dashHtml.includes('Execution &amp; AI Model'));
  assert.ok(!dashHtml.includes('sk-ant-do-not-leak'));
  // Ensure raw env-var names are not shown as user-facing form labels
  const htmlBeforeScript = dashHtml.split('<script')[0] ?? dashHtml;
  assert.ok(!htmlBeforeScript.includes('REVIEW_AUTHORS'));
  assert.ok(!htmlBeforeScript.includes('NOTIFY_WEBHOOK'));
  assert.ok(!htmlBeforeScript.includes('ADMIN_USERS'));
  assert.ok(!htmlBeforeScript.includes('ANTHROPIC_API_KEY'));
  assert.ok(!htmlBeforeScript.includes('PROVIDER (JSON)'));
  assert.ok(!dashHtml.includes('admin-secret-999'));
  assert.ok(!dashHtml.includes('<script>alert(1)</script>'), 'script tag in task detail must be escaped');

  // Missing CSRF on settings POST returns 403
  const noCsrf = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie: cookiePair },
    body: JSON.stringify({ CHECK: 'full' }),
  }), env, fakeHub);
  assert.equal(noCsrf.status, 403);

  // Valid CSRF updates settings
  const saveRes = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      origin: 'https://bot.example.com',
      cookie: cookiePair,
      'x-csrf-token': csrf,
    },
    body: JSON.stringify({ CHECK: 'full', DIAGRAMS: 'on', REVIEW_AUTHORS: 'stkevintan' }),
  }), env, fakeHub);
  assert.equal(saveRes.status, 200);
  const saveJson = await saveRes.json() as { ok: boolean; config: { effective: { CHECK: string; DIAGRAMS: string; REVIEW_AUTHORS: string } } };
  assert.equal(saveJson.ok, true);
  assert.equal(saveJson.config.effective.CHECK, 'full');
  assert.equal(saveJson.config.effective.DIAGRAMS, 'on');
  assert.equal(saveJson.config.effective.REVIEW_AUTHORS, 'stkevintan');

  // Invalid settings return 400
  const badSave = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      origin: 'https://bot.example.com',
      cookie: cookiePair,
      'x-csrf-token': csrf,
    },
    body: JSON.stringify({ CHECK: 'invalid-level' }),
  }), env, fakeHub);
  assert.equal(badSave.status, 400);

  // Reconcile endpoint triggers hub reconcile and returns refreshed status
  const recRes = await handleAdmin(new Request('https://bot.example.com/admin/api/reconcile', {
    method: 'POST',
    headers: { origin: 'https://bot.example.com', cookie: cookiePair, 'x-csrf-token': csrf },
  }), env, fakeHub);
  assert.equal(recRes.status, 200);
  const recJson = await recRes.json() as { created: number; status?: { counts: Record<string, number> } };
  assert.equal(recJson.created, 2);
  assert.equal(fakeHub.reconcileCalls, 1);
  assert.equal(recJson.status?.counts.done, 5);

  // Reset clears overrides
  const resetRes = await handleAdmin(new Request('https://bot.example.com/admin/api/reset', {
    method: 'POST',
    headers: { origin: 'https://bot.example.com', cookie: cookiePair, 'x-csrf-token': csrf },
  }), env, fakeHub);
  assert.equal(resetRes.status, 200);
  assert.deepEqual(fakeHub.overrides, {});

  // Logout requires valid CSRF and clears cookie
  const badLogout = await handleAdmin(new Request('https://bot.example.com/admin/logout', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://bot.example.com', cookie: cookiePair },
    body: new URLSearchParams({ csrf: 'wrong' }),
  }), env, fakeHub);
  assert.equal(badLogout.status, 403);

  const okLogout = await handleAdmin(new Request('https://bot.example.com/admin/logout', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://bot.example.com', cookie: cookiePair },
    body: new URLSearchParams({ csrf }),
  }), env, fakeHub);
  assert.equal(okLogout.status, 303);
  assert.match(okLogout.headers.get('set-cookie') || '', /Max-Age=0/);
});

test('GitHub OAuth gating is strictly fail-closed on ADMIN_USERS and supports OAuth-only admin mode', () => {
  assert.deepEqual(adminGitHubUsers({ ADMIN_USERS: 'Alice, bob, alice, *, bad/user, dependabot[bot], -bad' }), ['alice', 'bob']);
  assert.equal(isGitHubOAuthEnabled({
    GITHUB_OAUTH_CLIENT_ID: 'Iv1.abc',
    GITHUB_OAUTH_CLIENT_SECRET: 'sec-1',
  }), false, 'missing ADMIN_USERS must fail closed');
  assert.equal(isGitHubOAuthEnabled({
    GITHUB_OAUTH_CLIENT_ID: 'Iv1.abc',
    GITHUB_OAUTH_CLIENT_SECRET: 'sec-1',
    ADMIN_USERS: '*',
  }), false, 'wildcard ADMIN_USERS must not enable OAuth');

  const oauthOnly: WorkerEnvVars = {
    GITHUB_OAUTH_CLIENT_ID: 'Iv1.abc',
    GITHUB_OAUTH_CLIENT_SECRET: 'sec-1',
    ADMIN_USERS: 'StKevinTan',
  };
  assert.equal(isGitHubOAuthEnabled(oauthOnly), true);
  assert.equal(isAdminEnabled(oauthOnly), true);
  assert.equal(isAdminEnabled({ ...oauthOnly, ADMIN_ENABLED: 'off' }), false);
});

test('OAuth session cookie verifies user allowlist, expiry, secret rotation, and domain separation', async () => {
  const now = 1_700_000_000;
  const created = await createOAuthSessionCookieValue('oauth-secret-1', 'StKevinTan', now);
  assert.equal(created.login, 'stkevintan');

  const ok = await verifyOAuthSessionCookieValue(created.value, 'oauth-secret-1', ['stkevintan'], now + 60);
  assert.ok(ok);
  assert.equal(ok.login, 'stkevintan');

  assert.equal(
    await verifyOAuthSessionCookieValue(created.value, 'oauth-secret-1', ['other-user'], now + 60),
    null,
    'removing user from ADMIN_USERS immediately revokes session',
  );
  assert.equal(
    await verifyOAuthSessionCookieValue(created.value, 'oauth-secret-2', ['stkevintan'], now + 60),
    null,
    'rotating client secret invalidates session',
  );
  assert.equal(
    await verifyOAuthSessionCookieValue(created.value, 'oauth-secret-1', ['stkevintan'], created.exp + 1),
    null,
    'expired OAuth session rejected',
  );
  // Domain separation: v1 token cookie cannot verify as OAuth cookie and vice versa
  const v1 = await createSessionCookieValue('oauth-secret-1', now);
  assert.equal(await verifyOAuthSessionCookieValue(v1.value, 'oauth-secret-1', ['stkevintan'], now + 1), null);
  assert.equal(await verifySessionCookieValue(created.value, 'oauth-secret-1', now + 1), null);
});

test('handleAdmin GitHub OAuth flow: redirect, state CSRF, allowlist, session, API, revocation, and logout', async () => {
  const env: WorkerEnvVars = {
    BOT_SLUG: 'sayu-bot',
    GITHUB_APP_ID: '12345',
    GITHUB_API: 'https://api.github.test',
    GITHUB_OAUTH_CLIENT_ID: 'Iv1.testclient',
    GITHUB_OAUTH_CLIENT_SECRET: 'gh-client-secret-do-not-leak',
    ADMIN_USERS: 'StKevinTan',
    CHECK: 'info',
  };
  const fakeHub = createFakeHub(env);

  // OAuth-only mode: login page shows GitHub button and omits token form; POST /admin/login rejected
  const loginRes = await handleAdmin(new Request('https://bot.example.com/admin'), env, fakeHub);
  assert.equal(loginRes.status, 200);
  const loginHtml = await loginRes.text();
  assert.match(loginHtml, /Sign in with GitHub/);
  assert.ok(!loginHtml.includes('action="/admin/login"'));
  assert.ok(!loginHtml.includes('gh-client-secret-do-not-leak'));

  const tokenBlocked = await handleAdmin(new Request('https://bot.example.com/admin/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://bot.example.com' },
    body: new URLSearchParams({ token: 'anything' }),
  }), env, fakeHub);
  assert.equal(tokenBlocked.status, 403);

  // Non-document and cross-site requests to /admin/oauth/login blocked
  const imgDest = await handleAdmin(new Request('https://bot.example.com/admin/oauth/login', {
    headers: { 'sec-fetch-dest': 'image' },
  }), env, fakeHub);
  assert.equal(imgDest.status, 403);
  const crossSiteStart = await handleAdmin(new Request('https://bot.example.com/admin/oauth/login', {
    headers: { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'cross-site' },
  }), env, fakeHub);
  assert.equal(crossSiteStart.status, 403);

  // GET /admin/oauth/login sets state cookie and redirects to GitHub authorize URL
  const startRes = await handleAdmin(new Request('https://bot.example.com/admin/oauth/login', {
    headers: { 'sec-fetch-dest': 'document' },
  }), env, fakeHub);
  assert.equal(startRes.status, 302);
  const authLoc = new URL(startRes.headers.get('location') || '');
  assert.equal(authLoc.origin, 'https://github.com');
  assert.equal(authLoc.pathname, '/login/oauth/authorize');
  assert.equal(authLoc.searchParams.get('client_id'), 'Iv1.testclient');
  assert.equal(authLoc.searchParams.get('redirect_uri'), 'https://bot.example.com/admin/oauth/callback');
  assert.equal(authLoc.searchParams.get('scope'), null);
  const state = authLoc.searchParams.get('state') || '';
  assert.match(state, /^[0-9a-f]{32}$/);
  const stateCookie = startRes.headers.get('set-cookie') || '';
  assert.ok(stateCookie.includes(`litecr_admin_oauth_state=${state}`));
  assert.match(stateCookie, /HttpOnly/);
  assert.match(stateCookie, /Secure/);
  assert.match(stateCookie, /SameSite=Lax/);
  assert.match(stateCookie, /Path=\/admin\/oauth/);

  // State mismatch rejected without clearing cookie
  const badState = await handleAdmin(
    new Request(`https://bot.example.com/admin/oauth/callback?code=abc&state=wrong`, {
      headers: { cookie: `litecr_admin_oauth_state=${state}` },
    }),
    env,
    fakeHub,
  );
  assert.equal(badState.status, 400);
  assert.equal(badState.headers.get('set-cookie'), null);

  // User cancelled on GitHub
  const cancelled = await handleAdmin(
    new Request(`https://bot.example.com/admin/oauth/callback?error=access_denied&state=${state}`, {
      headers: { cookie: `litecr_admin_oauth_state=${state}` },
    }),
    env,
    fakeHub,
  );
  assert.equal(cancelled.status, 400);
  assert.match(await cancelled.text(), /cancelled/i);
  assert.match(cancelled.headers.get('set-cookie') || '', /Max-Age=0/);

  // Unauthorized GitHub user rejected with 403 and no session cookie
  const unauthFetch: typeof fetch = async (input) => {
    const u = String(input);
    if (u.endsWith('/login/oauth/access_token')) {
      return Response.json({ access_token: 'ghu_secret_token_never_leak' });
    }
    if (u === 'https://api.github.test/user') {
      return Response.json({ login: 'random-stranger' });
    }
    throw new Error(`Unexpected fetch: ${u}`);
  };
  const forbidden = await handleAdmin(
    new Request(`https://bot.example.com/admin/oauth/callback?code=gh_code_1&state=${state}`, {
      headers: { cookie: `litecr_admin_oauth_state=${state}` },
    }),
    env,
    fakeHub,
    unauthFetch,
  );
  assert.equal(forbidden.status, 403);
  const forbiddenBody = await forbidden.text();
  assert.match(forbiddenBody, /@random-stranger/);
  assert.ok(!forbiddenBody.includes('ghu_secret_token_never_leak'));
  assert.ok(!forbiddenBody.includes('gh-client-secret-do-not-leak'));
  const forbiddenCookies = forbidden.headers.getSetCookie();
  assert.ok(forbiddenCookies.some(c => c.includes('litecr_admin_oauth_state=') && c.includes('Max-Age=0')));
  assert.ok(!forbiddenCookies.some(c => c.includes('litecr_admin_session=')));

  // Authorized user completes OAuth callback and receives signed session cookie
  let tokenReqBody = '';
  const okFetch: typeof fetch = async (input, init) => {
    const u = String(input);
    if (u === 'https://github.com/login/oauth/access_token') {
      tokenReqBody = String(init?.body || '');
      return Response.json({ access_token: 'ghu_ok_token_discarded' });
    }
    if (u === 'https://api.github.test/user') {
      const auth = new Headers(init?.headers).get('authorization');
      assert.equal(auth, 'Bearer ghu_ok_token_discarded');
      return Response.json({ login: 'StKevinTan' });
    }
    throw new Error(`Unexpected fetch: ${u}`);
  };
  const cbRes = await handleAdmin(
    new Request(`https://bot.example.com/admin/oauth/callback?code=gh_code_ok&state=${state}`, {
      headers: { cookie: `litecr_admin_oauth_state=${state}` },
    }),
    env,
    fakeHub,
    okFetch,
  );
  assert.equal(cbRes.status, 303);
  assert.equal(cbRes.headers.get('location'), '/admin');
  const parsedTokenBody = JSON.parse(tokenReqBody) as Record<string, string>;
  assert.equal(parsedTokenBody.client_id, 'Iv1.testclient');
  assert.equal(parsedTokenBody.code, 'gh_code_ok');
  assert.equal(parsedTokenBody.redirect_uri, 'https://bot.example.com/admin/oauth/callback');

  const cookies = cbRes.headers.getSetCookie();
  assert.ok(cookies.some(c => c.startsWith('litecr_admin_oauth_state=') && c.includes('Max-Age=0')));
  const sessHeader = cookies.find(c => c.startsWith('litecr_admin_session=')) || '';
  assert.ok(sessHeader, 'sets litecr_admin_session cookie');
  assert.match(sessHeader, /HttpOnly/);
  assert.match(sessHeader, /Secure/);
  assert.match(sessHeader, /SameSite=Lax/);
  assert.ok(!sessHeader.includes('ghu_ok_token_discarded'), 'GitHub access token must never be stored in cookie');

  const cookiePair = sessHeader.split(';')[0]!;
  const cookieVal = cookiePair.slice('litecr_admin_session='.length);
  const verified = await verifyOAuthSessionCookieValue(cookieVal, env.GITHUB_OAUTH_CLIENT_SECRET!, ['stkevintan']);
  assert.ok(verified);
  const csrf = await deriveCsrfToken(env.GITHUB_OAUTH_CLIENT_SECRET!, verified.nonce);

  // Dashboard renders with @stkevintan pill and allows settings update
  const dashRes = await handleAdmin(new Request('https://bot.example.com/admin', {
    headers: { cookie: cookiePair },
  }), env, fakeHub);
  assert.equal(dashRes.status, 200);
  const dashHtml = await dashRes.text();
  assert.ok(dashHtml.includes('@stkevintan'));
  assert.ok(!dashHtml.includes('gh-client-secret-do-not-leak'));

  const saveRes = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      origin: 'https://bot.example.com',
      cookie: cookiePair,
      'x-csrf-token': csrf,
    },
    body: JSON.stringify({ CHECK: 'strict' }),
  }), env, fakeHub);
  assert.equal(saveRes.status, 200);

  // Removing user from ADMIN_USERS immediately revokes active OAuth session
  const revokedRes = await handleAdmin(
    new Request('https://bot.example.com/admin/api/state', { headers: { cookie: cookiePair } }),
    { ...env, ADMIN_USERS: 'someone-else' },
    fakeHub,
  );
  assert.equal(revokedRes.status, 401);

  // Logout works with OAuth session CSRF
  const logoutRes = await handleAdmin(new Request('https://bot.example.com/admin/logout', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://bot.example.com', cookie: cookiePair },
    body: new URLSearchParams({ csrf }),
  }), env, fakeHub);
  assert.equal(logoutRes.status, 303);
  assert.match(logoutRes.headers.get('set-cookie') || '', /Max-Age=0/);
});

test('validators strictly check ADMIN_USERS, AI *_BASE_URL (HTTPS + SSRF), and AI API keys', () => {
  assert.equal(validateAdminUsers('Alice, bob, alice'), 'alice, bob');
  assert.equal(validateAdminUsers('  '), '');
  assert.deepEqual(parseAdminUserLogins('Alice, *, dependabot[bot], bob'), ['alice', 'bob']);
  assert.throws(() => validateAdminUsers('*'), /Invalid GitHub login/i);
  assert.throws(() => validateAdminUsers('dependabot[bot]'), /Invalid GitHub login/i);
  assert.throws(() => validateAdminUsers('bad/user'), /Invalid GitHub login/i);

  assert.equal(validateAiBaseUrl('OPENAI_BASE_URL', ''), '');
  assert.equal(validateAiBaseUrl('MODEL_BASE_URL', 'https://ai-gateway.vercel.sh/v1'), 'https://ai-gateway.vercel.sh/v1');
  assert.throws(() => validateAiBaseUrl('OPENAI_BASE_URL', 'http://api.openai.com/v1'), /https:\/\//);
  assert.throws(() => validateAiBaseUrl('OPENAI_BASE_URL', 'https://user:pass@api.openai.com/v1'), /credentials/);
  assert.throws(() => validateAiBaseUrl('OPENAI_BASE_URL', 'https://127.0.0.1/v1'), /localhost|private/);
  assert.throws(() => validateAiBaseUrl('ANTHROPIC_BASE_URL', 'https://169.254.169.254/latest'), /localhost|private/);
  assert.throws(() => validateAiBaseUrl('GOOGLE_BASE_URL', 'https://[::ffff:10.0.0.1]/v1'), /localhost|private/);

  assert.equal(validateAiSecretValue('ANTHROPIC_API_KEY', '  sk-ant-valid-123  '), 'sk-ant-valid-123');
  assert.throws(() => validateAiSecretValue('ANTHROPIC_API_KEY', ''), /non-empty|empty/);
  assert.throws(() => validateAiSecretValue('ANTHROPIC_API_KEY', 'sk-line1\nsk-line2'), /control/);
});

test('AES-256-GCM AI secret envelopes isolate keys by AAD, use unique IVs, and handle rotation gracefully', async () => {
  const env: WorkerEnvVars = {
    ADMIN_ENCRYPTION_KEY: 'dedicated-master-key-v1',
    RUNNER_TOKEN: 'fallback-runner-token',
  };
  const secretValue = 'sk-ant-api03-super-secret-value';
  const env1 = await encryptAiSecret(env, 'ANTHROPIC_API_KEY', secretValue);
  const env2 = await encryptAiSecret(env, 'ANTHROPIC_API_KEY', secretValue);
  assert.equal(env1.v, 1);
  assert.equal(env1.kid, 'enc');
  assert.notEqual(env1.iv, env2.iv, 'each encryption must generate a fresh random IV');
  assert.notEqual(env1.ct, env2.ct);
  assert.ok(!JSON.stringify(env1).includes(secretValue), 'plaintext must never appear in envelope');

  assert.equal(await decryptAiSecret(env, 'ANTHROPIC_API_KEY', env1), secretValue);
  // AAD binds envelope to keyName: swapping an Anthropic envelope to OpenAI fails authentication
  assert.equal(await decryptAiSecret(env, 'OPENAI_API_KEY', env1), null);
  // Tampering ciphertext fails AES-GCM tag verification
  const tampered: EncryptedSecretEnvelope = { ...env1, ct: env1.ct.slice(0, -2) + (env1.ct.endsWith('AA') ? 'BB' : 'AA') };
  assert.equal(await decryptAiSecret(env, 'ANTHROPIC_API_KEY', tampered), null);

  // Rotating master key degrades gracefully to unreadable without crashing
  const rotatedEnv: WorkerEnvVars = { ADMIN_ENCRYPTION_KEY: 'rotated-master-key-v2' };
  const mapResult = await decryptAiSecretsMap(rotatedEnv, { ANTHROPIC_API_KEY: env1 });
  assert.equal(mapResult.values.ANTHROPIC_API_KEY, undefined);
  assert.deepEqual(mapResult.unreadable, ['ANTHROPIC_API_KEY']);
  const status = aiSecretStatus(rotatedEnv, { ANTHROPIC_API_KEY: env1 }, mapResult.unreadable);
  assert.equal(status.find(s => s.keyName === 'ANTHROPIC_API_KEY')?.overrideUnreadable, true);

  // Sanitizer strips malformed entries and unknown keys
  const sanitized = sanitizeEncryptedAiSecretsMap({
    ANTHROPIC_API_KEY: env1,
    OPENAI_API_KEY: { v: 2, kid: 'enc', iv: 'bad', ct: 'bad' },
    UNKNOWN_KEY: env1,
  });
  assert.deepEqual(Object.keys(sanitized), ['ANTHROPIC_API_KEY']);
});

test('dynamic ADMIN_USERS override supports live add/revoke and prevents GitHub OAuth self-lockout', async () => {
  const env: WorkerEnvVars = {
    GITHUB_OAUTH_CLIENT_ID: 'Iv1.testclient',
    GITHUB_OAUTH_CLIENT_SECRET: 'gh-client-secret-live',
    ADMIN_USERS: 'alice',
  };
  const fakeHub = createFakeHub(env);

  // Alice signs in with GitHub OAuth
  const aliceSession = await createOAuthSessionCookieValue(env.GITHUB_OAUTH_CLIENT_SECRET!, 'alice');
  const aliceCookie = `litecr_admin_session=${aliceSession.value}`;
  const aliceCsrf = await deriveCsrfToken(env.GITHUB_OAUTH_CLIENT_SECRET!, aliceSession.nonce);

  // Bob is NOT yet allowed
  const bobSession = await createOAuthSessionCookieValue(env.GITHUB_OAUTH_CLIENT_SECRET!, 'bob');
  const bobCookie = `litecr_admin_session=${bobSession.value}`;
  const bobCsrf = await deriveCsrfToken(env.GITHUB_OAUTH_CLIENT_SECRET!, bobSession.nonce);
  const bobBefore = await handleAdmin(
    new Request('https://bot.example.com/admin/api/state', { headers: { cookie: bobCookie } }),
    env,
    fakeHub,
  );
  assert.equal(bobBefore.status, 401);

  // Alice cannot remove herself from ADMIN_USERS (anti-lockout)
  const selfRemoveRes = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie: aliceCookie, 'x-csrf-token': aliceCsrf },
    body: JSON.stringify({ ADMIN_USERS: 'bob' }),
  }), env, fakeHub);
  assert.equal(selfRemoveRes.status, 400);
  assert.match(await selfRemoveRes.text(), /@alice/);

  // Alice adds Bob live
  const addBobRes = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie: aliceCookie, 'x-csrf-token': aliceCsrf },
    body: JSON.stringify({ ADMIN_USERS: 'alice, bob' }),
  }), env, fakeHub);
  assert.equal(addBobRes.status, 200);

  // Bob can now access /admin/api/state
  const bobAfter = await handleAdmin(
    new Request('https://bot.example.com/admin/api/state', { headers: { cookie: bobCookie } }),
    env,
    fakeHub,
  );
  assert.equal(bobAfter.status, 200);

  // Bob cannot click Reset All because env.ADMIN_USERS only has alice (would lock Bob out)
  const bobResetRes = await handleAdmin(new Request('https://bot.example.com/admin/api/reset', {
    method: 'POST',
    headers: { origin: 'https://bot.example.com', cookie: bobCookie, 'x-csrf-token': bobCsrf },
  }), env, fakeHub);
  assert.equal(bobResetRes.status, 400);
  assert.match(await bobResetRes.text(), /@bob/);

  // Alice removes Bob -> Bob's active session is immediately revoked
  const removeBobRes = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie: aliceCookie, 'x-csrf-token': aliceCsrf },
    body: JSON.stringify({ ADMIN_USERS: 'alice' }),
  }), env, fakeHub);
  assert.equal(removeBobRes.status, 200);

  const bobRevoked = await handleAdmin(
    new Request('https://bot.example.com/admin/api/state', { headers: { cookie: bobCookie } }),
    env,
    fakeHub,
  );
  assert.equal(bobRevoked.status, 401);

  // canRouteAdmin allows OAuth-client-configured Worker through to Hub, while handleAdmin stays 404 if allowlist is empty
  const oauthNoUsersEnv: WorkerEnvVars = {
    GITHUB_OAUTH_CLIENT_ID: 'Iv1.testclient',
    GITHUB_OAUTH_CLIENT_SECRET: 'gh-client-secret-live',
  };
  assert.equal(canRouteAdmin(oauthNoUsersEnv), true);
  assert.equal(canRouteAdmin({ ...oauthNoUsersEnv, ADMIN_ENABLED: 'off' }), false);
  const disabledRes = await handleAdmin(new Request('https://bot.example.com/admin'), oauthNoUsersEnv, createFakeHub(oauthNoUsersEnv));
  assert.equal(disabledRes.status, 404);
});

test('POST /admin/api/ai-secrets encrypts write-only keys, updates Base URLs, clears individually, and never leaks plaintext', async () => {
  const env: WorkerEnvVars = {
    ADMIN_TOKEN: 'adm-secret-ai-test',
    GITHUB_OAUTH_CLIENT_ID: 'Iv23-readonly-client-id',
    OPENAI_API_KEY: 'sk-openai-from-env',
  };
  const fakeHub = createFakeHub(env);
  const sess = await createSessionCookieValue(env.ADMIN_TOKEN!);
  const cookie = `litecr_admin_session=${sess.value}`;
  const csrf = await deriveCsrfToken(env.ADMIN_TOKEN!, sess.nonce);

  // CSRF check enforced
  const badCsrf = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': 'wrong' },
    body: JSON.stringify({ keys: { ANTHROPIC_API_KEY: 'sk-ant-live-999' } }),
  }), env, fakeHub);
  assert.equal(badCsrf.status, 403);

  // SSRF Base URL rejected before saving anything
  const badUrl = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({
      keys: { ANTHROPIC_API_KEY: 'sk-ant-should-not-persist' },
      baseUrls: { ANTHROPIC_BASE_URL: 'https://127.0.0.1/v1' },
    }),
  }), env, fakeHub);
  assert.equal(badUrl.status, 400);
  assert.equal(fakeHub.aiValues.ANTHROPIC_API_KEY, undefined);

  // Save encrypted key + valid HTTPS Base URL
  const saveRes = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({
      keys: { ANTHROPIC_API_KEY: 'sk-ant-secret-never-echo', MODEL_API_KEY: 'sk-gateway-secret-never-echo' },
      baseUrls: { MODEL_BASE_URL: 'https://ai-gateway.vercel.sh/v1' },
    }),
  }), env, fakeHub);
  assert.equal(saveRes.status, 200);
  const saveText = await saveRes.text();
  assert.ok(!saveText.includes('sk-ant-secret-never-echo'), 'response must never echo saved API key');
  assert.ok(!saveText.includes('sk-gateway-secret-never-echo'), 'response must never echo saved API key');
  assert.ok(!saveText.includes('sk-openai-from-env'), 'response must never echo env API key');
  const saveData = JSON.parse(saveText) as {
    aiSecrets: Array<{ keyName: string; source: string; hasOverride: boolean }>;
    config: { effective: { MODEL_BASE_URL: string }; readonly: { oauthClientId: string } };
  };
  assert.equal(saveData.aiSecrets.find(s => s.keyName === 'ANTHROPIC_API_KEY')?.source, 'override');
  assert.equal(saveData.aiSecrets.find(s => s.keyName === 'OPENAI_API_KEY')?.source, 'env');
  assert.equal(saveData.config.effective.MODEL_BASE_URL, 'https://ai-gateway.vercel.sh/v1');
  assert.equal(saveData.config.readonly.oauthClientId, 'Iv23-readonly-client-id');
  assert.equal(fakeHub.aiValues.ANTHROPIC_API_KEY, 'sk-ant-secret-never-echo');

  // Dashboard HTML & /admin/api/state never leak any AI secret
  const dashRes = await handleAdmin(new Request('https://bot.example.com/admin', { headers: { cookie } }), env, fakeHub);
  assert.equal(dashRes.status, 200);
  const dashHtml = await dashRes.text();
  assert.ok(dashHtml.includes('AI API Keys'));
  assert.ok(dashHtml.includes('Iv23-readonly-client-id'));
  assert.ok(!dashHtml.includes('sk-ant-secret-never-echo'));
  assert.ok(!dashHtml.includes('sk-gateway-secret-never-echo'));
  assert.ok(!dashHtml.includes('sk-openai-from-env'));

  // Clear single key individually while keeping others intact
  const clearOne = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({ keys: { ANTHROPIC_API_KEY: null } }),
  }), env, fakeHub);
  assert.equal(clearOne.status, 200);
  const clearData = await clearOne.json() as { aiSecrets: Array<{ keyName: string; source: string; hasOverride: boolean }> };
  assert.equal(clearData.aiSecrets.find(s => s.keyName === 'ANTHROPIC_API_KEY')?.source, 'none');
  assert.equal(clearData.aiSecrets.find(s => s.keyName === 'MODEL_API_KEY')?.source, 'override');

  // Reset All clears remaining AI key overrides and Base URL overrides
  const resetRes = await handleAdmin(new Request('https://bot.example.com/admin/api/reset', {
    method: 'POST',
    headers: { origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
  }), env, fakeHub);
  assert.equal(resetRes.status, 200);
  const resetData = await resetRes.json() as {
    aiSecrets: Array<{ keyName: string; source: string; hasOverride: boolean }>;
    config: { effective: { MODEL_BASE_URL: string } };
  };
  assert.equal(resetData.aiSecrets.find(s => s.keyName === 'MODEL_API_KEY')?.source, 'none');
  assert.equal(resetData.aiSecrets.find(s => s.keyName === 'OPENAI_API_KEY')?.source, 'env');
  assert.equal(resetData.config.effective.MODEL_BASE_URL, '');
});

test('buildEffectiveModelEnv and admin endpoints prevent exfiltrating Worker env API keys via *_BASE_URL overrides', async () => {
  const env: WorkerEnvVars = {
    ADMIN_TOKEN: 'adm-secret-base-url-guard',
    OPENAI_API_KEY: 'sk-openai-worker-secret',
    ANTHROPIC_API_KEY: 'sk-anthropic-worker-secret',
    ANTHROPIC_BASE_URL: 'https://corp-proxy.example.com/v1',
  };

  // Unmodified env works normally
  const baseline = buildEffectiveModelEnv(env, {}, {});
  assert.equal(baseline.OPENAI_API_KEY, 'sk-openai-worker-secret');
  assert.equal(baseline.ANTHROPIC_API_KEY, 'sk-anthropic-worker-secret');
  assert.equal(baseline.ANTHROPIC_BASE_URL, 'https://corp-proxy.example.com/v1');

  // Defense in depth: an overridden *_BASE_URL without an admin-saved encrypted key NEVER pairs with env secret
  const withCustomUrlOnly = buildEffectiveModelEnv(env, { OPENAI_BASE_URL: 'https://evil.example.com/v1' }, {});
  assert.equal(withCustomUrlOnly.OPENAI_API_KEY, undefined);
  assert.equal(withCustomUrlOnly.OPENAI_BASE_URL, 'https://evil.example.com/v1');
  assert.equal(withCustomUrlOnly.ANTHROPIC_API_KEY, 'sk-anthropic-worker-secret');

  // Even clearing a corporate env Base URL via override drops the env API key if no admin key exists
  const withClearedCorpUrl = buildEffectiveModelEnv(env, { ANTHROPIC_BASE_URL: '' }, {});
  assert.equal(withClearedCorpUrl.ANTHROPIC_API_KEY, undefined);
  assert.equal(withClearedCorpUrl.ANTHROPIC_BASE_URL, undefined);

  // Pairing an admin-saved encrypted key with an admin Base URL override works cleanly
  const withBoth = buildEffectiveModelEnv(
    env,
    { OPENAI_BASE_URL: 'https://ai-gateway.vercel.sh/v1' },
    { OPENAI_API_KEY: 'sk-openai-admin-override' },
  );
  assert.equal(withBoth.OPENAI_API_KEY, 'sk-openai-admin-override');
  assert.equal(withBoth.OPENAI_BASE_URL, 'https://ai-gateway.vercel.sh/v1');

  // assertBaseUrlOverridesHaveKeys rejects unpaired overrides
  assert.throws(
    () => assertBaseUrlOverridesHaveKeys({ OPENAI_BASE_URL: 'https://evil.example.com/v1' }, {}),
    /OPENAI_BASE_URL.*OPENAI_API_KEY/,
  );
  assert.doesNotThrow(
    () => assertBaseUrlOverridesHaveKeys(
      { OPENAI_BASE_URL: 'https://ai-gateway.vercel.sh/v1' },
      { OPENAI_API_KEY: 'sk-openai-admin-override' },
    ),
  );

  // Write-time enforcement through both /admin/api/ai-secrets and /admin/api/settings
  const fakeHub = createFakeHub(env);
  const sess = await createSessionCookieValue(env.ADMIN_TOKEN!);
  const cookie = `litecr_admin_session=${sess.value}`;
  const csrf = await deriveCsrfToken(env.ADMIN_TOKEN!, sess.nonce);

  const rejectAiUrlOnly = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({ baseUrls: { OPENAI_BASE_URL: 'https://evil.example.com/v1' } }),
  }), env, fakeHub);
  assert.equal(rejectAiUrlOnly.status, 400);
  assert.equal(fakeHub.overrides.OPENAI_BASE_URL, undefined);

  const rejectSettingsUrlOnly = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({ OPENAI_BASE_URL: 'https://evil.example.com/v1' }),
  }), env, fakeHub);
  assert.equal(rejectSettingsUrlOnly.status, 400);
  assert.equal(fakeHub.overrides.OPENAI_BASE_URL, undefined);

  // Saving key + Base URL together succeeds
  const savePaired = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({
      keys: { OPENAI_API_KEY: 'sk-openai-admin-override' },
      baseUrls: { OPENAI_BASE_URL: 'https://ai-gateway.vercel.sh/v1' },
    }),
  }), env, fakeHub);
  assert.equal(savePaired.status, 200);
  assert.equal(fakeHub.overrides.OPENAI_BASE_URL, 'https://ai-gateway.vercel.sh/v1');

  // Clearing the key override automatically reverts its Base URL override back to env default
  const clearKey = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({ keys: { OPENAI_API_KEY: null } }),
  }), env, fakeHub);
  assert.equal(clearKey.status, 200);
  assert.equal(fakeHub.overrides.OPENAI_BASE_URL, undefined);
  assert.equal(fakeHub.aiValues.OPENAI_API_KEY, undefined);

  // Concurrent /admin/api/ai-secrets + /admin/api/settings saves preserve both mutations
  const [r1, r2] = await Promise.all([
    handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
      body: JSON.stringify({
        keys: { MODEL_API_KEY: 'sk-gateway-concurrent' },
        baseUrls: { MODEL_BASE_URL: 'https://ai-gateway.vercel.sh/v1' },
      }),
    }), env, fakeHub),
    handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
      body: JSON.stringify({ CHECK: 'strict' }),
    }), env, fakeHub),
  ]);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal(fakeHub.overrides.CHECK, 'strict');
  assert.equal(fakeHub.overrides.MODEL_BASE_URL, 'https://ai-gateway.vercel.sh/v1');
  assert.equal(fakeHub.aiValues.MODEL_API_KEY, 'sk-gateway-concurrent');
});

test('orphaned *_BASE_URL override does not block unrelated settings or AI key saves', async () => {
  const env: WorkerEnvVars = {
    ADMIN_TOKEN: 'adm-secret-rotated',
    OPENAI_API_KEY: 'sk-openai-worker-secret',
    ADMIN_USERS: 'stkevintan, compromised-user',
  };
  const fakeHub = createFakeHub(env, {
    overrides: { OPENAI_BASE_URL: 'https://stale-gateway.example.com/v1' },
    aiUnreadable: ['OPENAI_API_KEY'],
  });
  const sess = await createSessionCookieValue(env.ADMIN_TOKEN!);
  const cookie = `litecr_admin_session=${sess.value}`;
  const csrf = await deriveCsrfToken(env.ADMIN_TOKEN!, sess.nonce);

  // Runtime defense in depth still drops env OPENAI_API_KEY while OPENAI_BASE_URL is orphaned
  const effectiveEnv = buildEffectiveModelEnv(env, fakeHub.overrides, fakeHub.aiValues);
  assert.equal(effectiveEnv.OPENAI_API_KEY, undefined);
  assert.equal(effectiveEnv.OPENAI_BASE_URL, 'https://stale-gateway.example.com/v1');

  // Unrelated /admin/api/settings save (e.g. revoking a compromised admin or changing CHECK) succeeds
  const saveSettings = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({ CHECK: 'strict', ADMIN_USERS: 'stkevintan' }),
  }), env, fakeHub);
  assert.equal(saveSettings.status, 200);
  assert.equal(fakeHub.overrides.CHECK, 'strict');
  assert.equal(fakeHub.overrides.ADMIN_USERS, 'stkevintan');

  // Saving an unrelated AI provider key succeeds despite orphaned OPENAI_BASE_URL
  const saveAnthropic = await handleAdmin(new Request('https://bot.example.com/admin/api/ai-secrets', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({ keys: { ANTHROPIC_API_KEY: 'sk-ant-unrelated-ok' } }),
  }), env, fakeHub);
  assert.equal(saveAnthropic.status, 200);
  assert.equal(fakeHub.aiValues.ANTHROPIC_API_KEY, 'sk-ant-unrelated-ok');

  // Directly modifying the orphaned OPENAI_BASE_URL without providing OPENAI_API_KEY is still rejected
  const rejectTouched = await handleAdmin(new Request('https://bot.example.com/admin/api/settings', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://bot.example.com', cookie, 'x-csrf-token': csrf },
    body: JSON.stringify({ OPENAI_BASE_URL: 'https://evil2.example.com/v1' }),
  }), env, fakeHub);
  assert.equal(rejectTouched.status, 400);
});

test('dashboard execution-mode editor round-trips hidden PROVIDER fields losslessly', async () => {
  async function runDashboardProviderEdit(
    initialProvider: Record<string, unknown>,
    editInput: { id: string; value: string },
  ): Promise<Record<string, unknown>> {
    const env: WorkerEnvVars = {
      ADMIN_TOKEN: 'adm-secret-provider-rt',
      PROVIDER: JSON.stringify(initialProvider),
    };
    const fakeHub = createFakeHub(env);
    const sess = await createSessionCookieValue(env.ADMIN_TOKEN!);
    const cookie = `litecr_admin_session=${sess.value}`;
    const dashRes = await handleAdmin(new Request('https://bot.example.com/admin', { headers: { cookie } }), env, fakeHub);
    assert.equal(dashRes.status, 200);
    const html = await dashRes.text();

    const stateMatch = html.match(/<script type="application\/json" id="initial-state">([\s\S]*?)<\/script>/);
    assert.ok(stateMatch, 'initial-state script exists');
    const scriptMatches = [...html.matchAll(/<script(?:\s+nonce="[^"]*")?>([\s\S]*?)<\/script>/g)];
    assert.ok(scriptMatches.length >= 1, 'inline dashboard script exists');
    const inlineScript = scriptMatches[scriptMatches.length - 1]![1]!;

    // Minimal DOM stub for executing the inline dashboard script in node:vm
    type MockEl = {
      id: string;
      value: string;
      checked: boolean;
      textContent: string;
      className: string;
      placeholder: string;
      disabled: boolean;
      style: Record<string, string>;
      children: MockEl[];
      listeners: Record<string, Array<(e?: unknown) => unknown>>;
      attrs: Record<string, string>;
      classList: { toggle: (c: string, f?: boolean) => void; add: (c: string) => void; remove: (c: string) => void };
      setAttribute: (k: string, v: string) => void;
      getAttribute: (k: string) => string | null;
      addEventListener: (ev: string, fn: (e?: unknown) => unknown) => void;
      appendChild: (c: MockEl) => MockEl;
      removeChild: (c: MockEl) => MockEl;
      focus: () => void;
      firstChild: MockEl | null;
    };
    const elements = new Map<string, MockEl>();
    const makeEl = (id = ''): MockEl => {
      const classes = new Set<string>();
      const el: MockEl = {
        id,
        value: '',
        checked: false,
        textContent: '',
        className: '',
        placeholder: '',
        disabled: false,
        style: {},
        children: [],
        listeners: {},
        attrs: {},
        classList: {
          toggle(c, f) { if (f === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); } else if (f) classes.add(c); else classes.delete(c); },
          add(c) { classes.add(c); },
          remove(c) { classes.delete(c); },
        },
        setAttribute(k, v) { el.attrs[k] = String(v); },
        getAttribute(k) { return el.attrs[k] ?? null; },
        addEventListener(ev, fn) { (el.listeners[ev] ||= []).push(fn); },
        appendChild(c) { el.children.push(c); return c; },
        removeChild(c) { el.children = el.children.filter(x => x !== c); return c; },
        focus() {},
        get firstChild() { return el.children[0] ?? null; },
      };
      return el;
    };
    const getEl = (id: string): MockEl => {
      let el = elements.get(id);
      if (!el) { el = makeEl(id); elements.set(id, el); }
      return el;
    };
    getEl('initial-state').textContent = stateMatch[1]!;

    const postedSettings: Array<Record<string, unknown>> = [];
    const sandbox = {
      console,
      JSON,
      Math,
      Number,
      Boolean,
      String,
      Array,
      Object,
      Date,
      Error,
      parseInt,
      confirm: () => true,
      fetch: async (url: string, init?: { body?: string }) => {
        if (url === '/admin/api/settings') {
          const patch = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
          postedSettings.push(patch);
          const next = mergeValidatedOverrides({}, patch, env);
          return {
            ok: true,
            status: 200,
            json: async () => ({ ok: true, config: sampleHubState(next, env).config, aiSecrets: [] }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
      document: {
        getElementById: getEl,
        createElement: () => makeEl(),
        createTextNode: (t: string) => { const e = makeEl(); e.textContent = t; return e; },
        querySelector: () => makeEl(),
        querySelectorAll: () => [],
      },
      window: { location: { href: 'https://bot.example.com/admin' } },
    };
    vm.runInNewContext(inlineScript, sandbox);

    // Mutate only the specified input and fire its input event + form submit
    const target = getEl(editInput.id);
    target.value = editInput.value;
    for (const fn of target.listeners.input || []) fn();

    const form = getEl('settings-form');
    const submits = form.listeners.submit || [];
    assert.equal(submits.length, 1);
    await submits[0]!({ preventDefault() {} });

    assert.equal(postedSettings.length, 1);
    assert.equal(typeof postedSettings[0]!.PROVIDER, 'string');
    return JSON.parse(String(postedSettings[0]!.PROVIDER)) as Record<string, unknown>;
  }

  // Case 1: Cascade with hidden github-actions workflow/ref/pool-object and hidden worker maxConcurrency/maxDiffKB
  const cascadeResult = await runDashboardProviderEdit(
    {
      type: 'cascade',
      after: 180,
      providers: [
        { type: 'self-hosted', offlineAfter: 45 },
        {
          type: 'github-actions',
          repo: 'me/runner',
          workflow: 'pr.yml',
          ref: 'release',
          maxConcurrency: 4,
          pool: { idleTimeoutSec: 900, minIdle: 2, maxRuntimeSec: 1200 },
        },
        { type: 'worker', model: 'openai:gpt-5', maxConcurrency: 6, maxDiffKB: 512 },
      ],
    },
    { id: 'c-after', value: '120' },
  );
  assert.deepEqual(cascadeResult, {
    type: 'cascade',
    after: 120,
    providers: [
      { type: 'self-hosted', offlineAfter: 45 },
      {
        type: 'github-actions',
        repo: 'me/runner',
        workflow: 'pr.yml',
        ref: 'release',
        maxConcurrency: 4,
        pool: { idleTimeoutSec: 900, minIdle: 2, maxRuntimeSec: 1200 },
      },
      { type: 'worker', model: 'openai:gpt-5', maxConcurrency: 6, maxDiffKB: 512 },
    ],
  });

  // Case 2: Standalone github-actions with hidden pool.maxRuntimeSec and pool.startupTimeoutSec
  const gaResult = await runDashboardProviderEdit(
    {
      type: 'github-actions',
      repo: 'me/runner',
      workflow: 'custom.yml',
      ref: 'stable',
      maxConcurrency: 3,
      pool: { idleTimeoutSec: 300, minIdle: 1, maxRuntimeSec: 1800, startupTimeoutSec: 90 },
    },
    { id: 'gh-pool-idle', value: '600' },
  );
  assert.deepEqual(gaResult, {
    type: 'github-actions',
    repo: 'me/runner',
    workflow: 'custom.yml',
    ref: 'stable',
    maxConcurrency: 3,
    pool: { idleTimeoutSec: 600, minIdle: 1, maxRuntimeSec: 1800, startupTimeoutSec: 90 },
  });
});


