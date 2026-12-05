import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildProvider, GitHubActions, type CascadeStage, type ProviderHub, type SchedulableTask } from '../worker/src/providers.ts';
import { graphqlAuthorAllowed, reopenWaitMs } from '../worker/src/util.ts';
import { computeAdmissionDeadlineMs, startSelfHosted } from '../runner/self-hosted.ts';
import { loadConfig } from '../core/config.ts';
import { BOT, makeGitRemote, startFakeGitHub } from './fake-github.ts';

interface FakeSaved {
  where: string;
  sched: Record<string, CascadeStage>;
}

interface FakeHub extends ProviderHub<SchedulableTask, { st: { id: string } }> {
  saved: FakeSaved[];
  notes: string[];
  save(t: SchedulableTask, where: string): void;
}

// A stand-in for the Hub: records what was assigned where, with the task's schedule as it was saved.
function fakeHub({ runners = 0, actionsFail = false, apiKey = 'k' } = {}): FakeHub {
  const hub: FakeHub = {
    env: { ANTHROPIC_API_KEY: apiKey },
    saved: [],
    notes: [],
    freeRunner: () => (runners ? { st: { id: 'r1' } } : null),
    runnerCount: () => runners,
    lastRunnerSeen: () => 0,
    inflight: () => 0,
    notify: (t: string) => { hub.notes.push(t); },
    save(t, where) { hub.saved.push({ where, sched: JSON.parse(JSON.stringify(t.sched)) as Record<string, CascadeStage> }); },
    async assignToRunner(t, path) { hub.save(t, path); },
    async dispatchWorkflow(t, path) { if (actionsFail) throw new Error('403'); hub.save(t, path); },
    async reviewInWorker(t, path) { hub.save(t, path); },
  };
  return hub;
}

const makeTask = (sched: Record<string, CascadeStage> = {}, updated_at = Date.now()): SchedulableTask => ({
  id: 1,
  repo: 'acme/app',
  pr: 1,
  sched,
  updated_at,
});

const tree = {
  type: 'cascade',
  after: 180,
  providers: [{ type: 'self-hosted', offlineAfter: 60 }, { type: 'github-actions', repo: 'me/r' }, { type: 'worker' }],
};

test('cascade skips an offline self-hosted provider and saves its stage with the assignment', async () => {
  const hub = fakeHub();
  const p = buildProvider(tree, hub);
  const t = makeTask();
  assert.equal(await p.offer(t), 'assigned');
  assert.deepEqual(hub.saved.at(-1)?.where, 'p.1');
  assert.equal(hub.saved.at(-1)?.sched.p?.i, 1);
});

test('a failure moves the retry to the next provider', async () => {
  const hub = fakeHub();
  const p = buildProvider(tree, hub);
  const t = makeTask();
  await p.offer(t);
  t.sched = hub.saved.at(-1)!.sched; // as reloaded from storage
  assert.equal(p.fail(t, 'p.1'), true);
  assert.equal(await p.offer(t), 'assigned');
  assert.equal(hub.saved.at(-1)?.where, 'p.2');
});

test('waiting longer than `after` moves on; an online runner takes the task', async () => {
  const busy = fakeHub({ runners: 1 });
  busy.freeRunner = () => null;
  const p = buildProvider(tree, busy);
  const t = makeTask({ p: { i: 0, since: Date.now() - 181e3 } });
  assert.equal(await p.offer(t), 'assigned');
  assert.equal(busy.saved.at(-1)?.where, 'p.1');
  const free = fakeHub({ runners: 1 });
  assert.equal(await buildProvider(tree, free).offer(makeTask()), 'assigned');
  assert.equal(free.saved.at(-1)?.where, 'p.0');
});

test('the worker provider is unavailable without a model key; default tree is the worker provider', async () => {
  const hub = fakeHub({ apiKey: '' });
  assert.equal(await buildProvider({ type: 'worker' }, hub).offer(makeTask()), 'unavailable');
  assert.equal(await buildProvider({ type: 'github-actions', repo: 'me/r' }, fakeHub({ actionsFail: true })).offer(makeTask()), 'unavailable');
  assert.throws(() => buildProvider({ type: 'nope' }, hub), /unknown provider/);

  // In-Worker provider uses hub.modelEnv() overrides (e.g. /admin encrypted keys) when env has no key
  const overrideHub = fakeHub({ apiKey: '' });
  overrideHub.modelEnv = () => ({ OPENAI_API_KEY: 'sk-override' });
  assert.equal(
    await buildProvider({ type: 'worker', model: 'openai:gpt-5' }, overrideHub).offer(makeTask()),
    'assigned',
  );
});

test('graphqlAuthorAllowed strips only a literal [bot] suffix', () => {
  assert.equal(graphqlAuthorAllowed(['scott', 'bob'], 'Scott'), true);
  assert.equal(graphqlAuthorAllowed(['bob'], 'bo'), false);
  assert.equal(graphqlAuthorAllowed(['dependabot[bot]'], 'dependabot'), true);
  assert.equal(graphqlAuthorAllowed(['alice'], 'Copilot'), false);
});

test('reopenWaitMs gives failed tasks one 30-min reopen then backs off to 6 h and 24 h', () => {
  assert.equal(reopenWaitMs('done', 0), 6 * 3600 * 1000);
  assert.equal(reopenWaitMs('skipped', 0), 6 * 3600 * 1000);
  assert.equal(reopenWaitMs('failed', 0), 30 * 60 * 1000);
  assert.equal(reopenWaitMs('failed', 1), 6 * 3600 * 1000);
  assert.equal(reopenWaitMs('failed', 2), 24 * 3600 * 1000);
  assert.equal(reopenWaitMs('failed', 10), 24 * 3600 * 1000);
});

interface PoolFakeHub extends FakeHub {
  booted: string[];
  poolRunners: Map<string, number>;
  poolBoots: Map<string, number>;
  poolDemand: Map<string, number>;
  poolBackedOff: Set<string>;
  resetSweep(): void;
}

function poolFakeHub({
  selfHosted = 0,
  actionsFail = false,
  apiKey = 'k',
} = {}): PoolFakeHub {
  const poolRunners = new Map<string, number>();
  const poolBoots = new Map<string, number>();
  const poolDemand = new Map<string, number>();
  const poolBackedOff = new Set<string>();
  const booted: string[] = [];
  const hub: PoolFakeHub = {
    env: { ANTHROPIC_API_KEY: apiKey },
    saved: [],
    notes: [],
    booted,
    poolRunners,
    poolBoots,
    poolDemand,
    poolBackedOff,
    resetSweep() { poolDemand.clear(); },
    freeRunner: (group = '') => {
      const n = group ? (poolRunners.get(group) || 0) : selfHosted;
      return n > 0 ? { st: { id: `${group || 'sh'}-1` } } : null;
    },
    runnerCount: (group = '') => (group ? (poolRunners.get(group) || 0) : selfHosted),
    lastRunnerSeen: () => 0,
    inflight: () => 0,
    bootingWorkers: (path: string) => poolBoots.get(path) || 0,
    notePoolDemand: (path: string) => {
      const n = (poolDemand.get(path) || 0) + 1;
      poolDemand.set(path, n);
      return n;
    },
    isPoolBootBackedOff: (path: string) => poolBackedOff.has(path),
    notify: (t: string) => { hub.notes.push(t); },
    save(t, where) { hub.saved.push({ where, sched: JSON.parse(JSON.stringify(t.sched)) as Record<string, CascadeStage> }); },
    async assignToRunner(t, path) { hub.save(t, path); },
    async dispatchWorkflow(t, path) { if (actionsFail) throw new Error('403'); hub.save(t, path); },
    async dispatchPoolWorker(path) {
      if (actionsFail) throw new Error('403');
      booted.push(path);
      poolBoots.set(path, (poolBoots.get(path) || 0) + 1);
    },
    async reviewInWorker(t, path) { hub.save(t, path); },
  };
  return hub;
}

test('github-actions warm pool boots on demand up to maxConcurrency and reuses warm runners without re-dispatch', async () => {
  const hub = poolFakeHub();
  const p = buildProvider({ type: 'github-actions', repo: 'me/runner', maxConcurrency: 2, pool: true }, hub);

  // Sweep 1: 1 task arrives -> boots 1 worker and waits
  assert.equal(await p.offer(makeTask()), 'wait');
  assert.deepEqual(hub.booted, ['p']);

  // Sweep 2 (alarm tick): same 1 task still waiting -> does NOT boot a second worker
  hub.resetSweep();
  assert.equal(await p.offer(makeTask()), 'wait');
  assert.equal(hub.booted.length, 1);

  // Sweep 3: burst of 3 pending tasks -> boots a 2nd worker, caps 3rd at maxConcurrency=2
  hub.resetSweep();
  assert.equal(await p.offer(makeTask()), 'wait');
  assert.equal(await p.offer(makeTask()), 'wait');
  assert.equal(await p.offer(makeTask()), 'wait');
  assert.equal(hub.booted.length, 2);

  // Warm worker connects in group "pool:p" -> assigns immediately with zero new dispatches
  hub.poolBoots.set('p', 0);
  hub.poolRunners.set('pool:p', 1);
  hub.resetSweep();
  assert.equal(await p.offer(makeTask()), 'assigned');
  assert.equal(hub.saved.at(-1)?.where, 'p');
  assert.equal(hub.booted.length, 2);
});

test('github-actions warm pool returns unavailable on dispatch failure or backoff when no workers exist', async () => {
  const failing = poolFakeHub({ actionsFail: true });
  const pFail = buildProvider({ type: 'github-actions', repo: 'me/runner', pool: true }, failing);
  assert.equal(await pFail.offer(makeTask()), 'unavailable');
  assert.equal(failing.notes.length, 1);

  const backedOff = poolFakeHub();
  backedOff.poolBackedOff.add('p');
  const pBack = buildProvider({ type: 'github-actions', repo: 'me/runner', pool: true }, backedOff);
  assert.equal(await pBack.offer(makeTask()), 'unavailable');
});

test('visibility routing splits public and private repos fail-closed across cascade pools', async () => {
  const hub = poolFakeHub();
  const splitTree = {
    type: 'cascade',
    after: 180,
    providers: [
      { type: 'github-actions', repo: 'me/public-runner', visibility: 'public' as const, pool: true },
      { type: 'github-actions', repo: 'me/private-runner', visibility: 'private' as const, pool: true },
    ],
  };
  const p = buildProvider(splitTree, hub);

  // Public repo -> routed ONLY to public pool (p.0)
  const pubTask: SchedulableTask = { ...makeTask(), repo_private: 0 };
  assert.equal(await p.offer(pubTask), 'wait');
  assert.deepEqual(hub.booted, ['p.0']);

  // Even after `after` expires, public task MUST NOT spill into private-only provider (p.1)
  hub.resetSweep();
  pubTask.sched.p = { i: 0, since: Date.now() - 300e3 };
  assert.equal(await p.offer(pubTask), 'wait');
  assert.equal(pubTask.sched.p.i, 0);
  assert.deepEqual(hub.booted, ['p.0']);

  // Private repo -> skips public pool immediately and boots private pool (p.1)
  hub.resetSweep();
  const privTask: SchedulableTask = { ...makeTask(), id: 2, repo_private: 1 };
  assert.equal(await p.offer(privTask), 'wait');
  assert.deepEqual(hub.booted, ['p.0', 'p.1']);
  assert.equal(privTask.sched.p?.i, 1);

  // Unknown visibility (null/undefined) -> fail-closed: NEVER sent to visibility:"public", routed to private pool (p.1)
  hub.resetSweep();
  hub.poolRunners.set('pool:p.0', 1);
  hub.poolRunners.set('pool:p.1', 1);
  const unknownTask: SchedulableTask = { ...makeTask(), id: 3, repo_private: null };
  assert.equal(await p.offer(unknownTask), 'assigned');
  assert.equal(hub.saved.at(-1)?.where, 'p.1');

  // Public task with warm public runner -> assigned to p.0 immediately
  const pubTask2: SchedulableTask = { ...makeTask(), id: 4, repo_private: 0 };
  assert.equal(await p.offer(pubTask2), 'assigned');
  assert.equal(hub.saved.at(-1)?.where, 'p.0');

  // Cascade.fail on public task in [public-pool, private-pool, worker] jumps straight over private-pool to worker!
  const withFallback = buildProvider({
    type: 'cascade',
    after: 180,
    providers: [
      { type: 'github-actions', repo: 'me/public-runner', visibility: 'public' as const, pool: true },
      { type: 'github-actions', repo: 'me/private-runner', visibility: 'private' as const, pool: true },
      { type: 'worker' },
    ],
  }, hub);
  const pubFailTask: SchedulableTask = { ...makeTask(), id: 5, repo_private: 0 };
  assert.equal(await withFallback.offer(pubFailTask), 'assigned');
  assert.equal(hub.saved.at(-1)?.where, 'p.0');
  assert.equal(withFallback.fail(pubFailTask, 'p.0'), true);
  assert.equal(pubFailTask.sched.p?.i, 2);
  assert.equal(await withFallback.offer(pubFailTask), 'assigned');
  assert.equal(hub.saved.at(-1)?.where, 'p.2');
});

test('pool maxRuntimeSec is clamped and computeAdmissionDeadlineMs reserves room for an in-flight review', () => {
  const hub = poolFakeHub();
  const hi = buildProvider({ type: 'github-actions', repo: 'me/r', pool: { maxRuntimeSec: 99999 } }, hub);
  const lo = buildProvider({ type: 'github-actions', repo: 'me/r', pool: { maxRuntimeSec: 5 } }, hub);
  assert.ok(hi instanceof GitHubActions && hi.pool);
  assert.ok(lo instanceof GitHubActions && lo.pool);
  assert.equal(hi.pool.maxRuntimeSec, 3000);
  assert.equal(lo.pool.maxRuntimeSec, 60);

  // 85-min job deadline - 40-min review timeout = 45-min admission cutoff (caps 50-min maxRuntimeMs)
  assert.equal(computeAdmissionDeadlineMs({ maxRuntimeMs: 3000e3, jobDeadlineMs: 5100e3, taskTimeoutMs: 2400e3 }), 2700e3);
  // Longer review timeout (60 min) drains even earlier (25 min) so 25 + 60 = 85 min < 90-min job cap
  assert.equal(computeAdmissionDeadlineMs({ maxRuntimeMs: 2700e3, jobDeadlineMs: 5100e3, taskTimeoutMs: 3600e3 }), 1500e3);
  // Standalone maxRuntimeMs without jobDeadlineMs is respected verbatim
  assert.equal(computeAdmissionDeadlineMs({ maxRuntimeMs: 500, taskTimeoutMs: 2400e3 }), 500);
  // Huge taskTimeoutMs never collapses admission window to 0
  assert.ok(computeAdmissionDeadlineMs({ maxRuntimeMs: 2700e3, jobDeadlineMs: 5100e3, taskTimeoutMs: 99999e3 }) > 0);
});

test('draining runner with an in-flight task reconnects after socket drop with draining: true and running ids', async () => {
  const git = makeGitRemote();
  const gh = await startFakeGitHub({ head: git.head, bare: git.bare });
  const origWS = globalThis.WebSocket;
  const prevDelay = process.env.FAKE_FIRST_PASS_DELAY_MS;
  const hellos: Array<Record<string, unknown>> = [];
  const results: Array<Record<string, unknown>> = [];
  let socketsOpened = 0;

  class ReconnectingFakeWS {
    readyState = 1;
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onclose: ((ev: { code: number; reason: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    readonly index: number;
    constructor() {
      this.index = ++socketsOpened;
      setTimeout(() => {
        this.onopen?.();
        if (this.index === 1) {
          this.onmessage?.({ data: JSON.stringify({ type: 'ready', runnerId: 'r-1' }) });
          this.onmessage?.({
            data: JSON.stringify({
              type: 'task',
              id: 91,
              attempt: 1,
              token: 'inst-token',
              task: { repo: 'acme/app', pr: 1, trigger: 'auto', headSha: git.head },
            }),
          });
          // Drain while task #91 is still in flight, then drop the socket abruptly
          setTimeout(() => {
            this.onmessage?.({ data: JSON.stringify({ type: 'drain', reason: 'test-drain' }) });
            this.readyState = 3;
            this.onclose?.({ code: 1006, reason: 'network blip' });
          }, 80);
        } else {
          this.onmessage?.({ data: JSON.stringify({ type: 'ready', runnerId: 'r-2' }) });
          this.onmessage?.({ data: JSON.stringify({ type: 'drain_ack' }) });
        }
      }, 10);
    }
    send(data: string | ArrayBufferLike | Blob | ArrayBufferView): void {
      const m = JSON.parse(String(data)) as Record<string, unknown>;
      if (m.type === 'hello') hellos.push(m);
      if (m.type === 'result') results.push(m);
    }
    close(): void {
      this.readyState = 3;
    }
  }

  try {
    process.env.FAKE_FIRST_PASS_DELAY_MS = '1500';
    globalThis.WebSocket = ReconnectingFakeWS as unknown as typeof WebSocket;
    const cfg = loadConfig({
      BOT_SLUG: BOT,
      GITHUB_API: gh.api,
      GITHUB_GIT_BASE: git.gitBase,
      WORK_DIR: path.join(git.root, 'wd'),
      ANTHROPIC_API_KEY: 'test-model-key',
      ANTHROPIC_BASE_URL: gh.api,
      REVIEW_AUTHORS: 'alice',
    });
    const handle = startSelfHosted({
      workerUrl: 'https://worker.test',
      runnerToken: 'tok',
      group: 'pool:p.0',
      via: 'github-actions',
      config: cfg,
      notify: () => {},
      log: () => {},
    });
    await handle.done;
    assert.equal(socketsOpened, 2, 'draining runner with in-flight task must reconnect after socket drop');
    assert.equal(hellos[1]?.draining, true);
    assert.deepEqual(hellos[1]?.running, [91]);
    assert.equal(results.length, 1);
    assert.equal(results[0]?.id, 91);
    assert.equal(results[0]?.status, 'done');
  } finally {
    globalThis.WebSocket = origWS;
    if (prevDelay === undefined) delete process.env.FAKE_FIRST_PASS_DELAY_MS; else process.env.FAKE_FIRST_PASS_DELAY_MS = prevDelay;
    gh.server.close();
    fs.rmSync(git.root, { recursive: true, force: true });
  }
});
