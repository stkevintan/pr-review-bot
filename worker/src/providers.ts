import { modelKeys, type ModelEnv } from './llm.ts';
import type { WorkerEnvVars } from './util.ts';
// Review providers. Each one answers an offer of a pending task with
//   'assigned'     it took the task (the hub has marked it assigned to this provider)
//   'wait'         it could take it later (busy, briefly offline)
//   'unavailable'  it cannot take it now; a cascade moves on at once
// The PROVIDER setting is a JSON tree of them (default: {"type":"worker"}), e.g.
//   {"type":"cascade","after":180,"providers":[{"type":"self-hosted"},{"type":"github-actions","repo":"me/runner"}]}

export type OfferOutcome = 'assigned' | 'wait' | 'unavailable';
export type RepoVisibility = 'public' | 'private';

export interface CascadeStage {
  i: number;
  since: number;
}

export interface SchedulableTask {
  id: number;
  repo: string;
  pr: number;
  repo_private?: number | null;
  updated_at?: number;
  sched: Record<string, CascadeStage>;
}

export interface GitHubActionsPoolSpec {
  idleTimeoutSec?: number;
  maxRuntimeSec?: number;
  minIdle?: number;
  startupTimeoutSec?: number;
}

export interface GitHubActionsPoolConfig {
  idleTimeoutSec: number;
  maxRuntimeSec: number;
  minIdle: number;
  startupTimeoutSec: number;
}

export interface ProviderHub<TTask extends SchedulableTask = SchedulableTask, TRunner = unknown> {
  env: WorkerEnvVars;
  modelEnv?(): ModelEnv;
  freeRunner(group?: string): TRunner | null;
  runnerCount(group?: string): number;
  lastRunnerSeen(): number;
  assignToRunner(task: TTask, path: string, runner: TRunner): Promise<void>;
  inflight(path: string): number;
  dispatchWorkflow(task: TTask, path: string, provider: GitHubActions): Promise<void>;
  bootingWorkers?(path: string): number;
  notePoolDemand?(path: string): number;
  isPoolBootBackedOff?(path: string): boolean;
  dispatchPoolWorker?(path: string, provider: GitHubActions): Promise<void>;
  reviewInWorker(task: TTask, path: string, provider: InWorker): Promise<void>;
  notify(text: string, key?: string): void;
}

export interface ProviderSpec {
  type: string;
  visibility?: RepoVisibility;
  offlineAfter?: number;
  repo?: string;
  workflow?: string;
  ref?: string;
  maxConcurrency?: number;
  pool?: boolean | GitHubActionsPoolSpec;
  model?: string;
  maxDiffKB?: number;
  after?: number;
  providers?: ProviderSpec[];
}

export interface ProviderNode<TTask extends SchedulableTask = SchedulableTask> {
  readonly path: string;
  readonly kind: 'self-hosted' | 'github-actions' | 'worker' | 'cascade';
  readonly leaseMs?: number;
  readonly children?: ProviderNode<TTask>[];
  accepts?(task: TTask): boolean;
  offer(task: TTask): Promise<OfferOutcome>;
  fail(task: TTask, providerPath: string): boolean;
}

function parseVisibility(v: unknown): RepoVisibility | null {
  if (v === undefined || v === null || v === '') return null;
  if (v === 'public' || v === 'private') return v;
  throw new Error(`unknown provider visibility ${String(v)} (expected "public" or "private")`);
}

/** Fail-closed visibility filter: unknown repo visibility (null/undefined) never matches "public". */
export function matchesVisibility(visibility: RepoVisibility | null, repoPrivate: number | null | undefined): boolean {
  if (!visibility) return true;
  if (visibility === 'public') return repoPrivate === 0;
  return repoPrivate !== 0;
}

const MAX_POOL_RUNTIME_SEC = 3000; // 50 min cap, leaving headroom for in-flight reviews before the workflow timeout

function parsePoolConfig(spec: ProviderSpec['pool'], max: number): GitHubActionsPoolConfig | null {
  if (!spec) return null;
  const raw: GitHubActionsPoolSpec = spec === true ? {} : spec;
  const idleRaw = raw.idleTimeoutSec === undefined ? 300 : Number(raw.idleTimeoutSec);
  if (!Number.isFinite(idleRaw) || idleRaw <= 0) return null;
  const maxRuntimeRaw = raw.maxRuntimeSec === undefined ? 2700 : Number(raw.maxRuntimeSec);
  const minIdleRaw = raw.minIdle === undefined ? 1 : Number(raw.minIdle);
  const startupRaw = raw.startupTimeoutSec === undefined ? 300 : Number(raw.startupTimeoutSec);
  return {
    idleTimeoutSec: Math.max(10, Math.floor(idleRaw)),
    maxRuntimeSec: Math.max(60, Math.min(MAX_POOL_RUNTIME_SEC, Math.floor(Number.isFinite(maxRuntimeRaw) ? maxRuntimeRaw : 2700))),
    minIdle: Math.max(0, Math.min(max, Math.floor(Number.isFinite(minIdleRaw) ? minIdleRaw : 1))),
    startupTimeoutSec: Math.max(30, Math.floor(Number.isFinite(startupRaw) ? startupRaw : 300)),
  };
}

export function buildProvider<TTask extends SchedulableTask = SchedulableTask, TRunner = unknown>(
  spec: string | ProviderSpec,
  hub: ProviderHub<TTask, TRunner>,
  path = 'p',
): ProviderNode<TTask> {
  const parsed: ProviderSpec = typeof spec === 'string' ? JSON.parse(spec) as ProviderSpec : spec;
  switch (parsed.type) {
    case 'self-hosted': return new SelfHosted(parsed, hub, path);
    case 'github-actions': return new GitHubActions(parsed, hub, path);
    case 'cascade': return new Cascade(parsed, hub, path);
    case 'worker': return new InWorker(parsed, hub, path);
    default: throw new Error(`unknown provider type ${parsed.type}`);
  }
}

const MIN = 60 * 1000;

export class SelfHosted<TTask extends SchedulableTask = SchedulableTask, TRunner = unknown> implements ProviderNode<TTask> {
  hub: ProviderHub<TTask, TRunner>;
  path: string;
  kind: 'self-hosted' = 'self-hosted';
  leaseMs = 60 * MIN;
  offlineAfter: number;
  visibility: RepoVisibility | null;

  constructor(spec: ProviderSpec, hub: ProviderHub<TTask, TRunner>, path: string) {
    this.hub = hub;
    this.path = path;
    this.offlineAfter = Number(spec.offlineAfter ?? 60) * 1000; // no runner for this long = unavailable
    this.visibility = parseVisibility(spec.visibility);
  }

  accepts(task: TTask): boolean {
    return matchesVisibility(this.visibility, task.repo_private);
  }

  async offer(task: TTask): Promise<OfferOutcome> {
    if (!this.accepts(task)) return 'unavailable';
    const runner = this.hub.freeRunner('');
    if (runner) {
      await this.hub.assignToRunner(task, this.path, runner);
      return 'assigned';
    }
    if (this.hub.runnerCount('') > 0) return 'wait'; // connected but busy
    return Date.now() - this.hub.lastRunnerSeen() > this.offlineAfter ? 'unavailable' : 'wait';
  }

  fail(): boolean { return false; }
}

export class GitHubActions<TTask extends SchedulableTask = SchedulableTask, TRunner = unknown> implements ProviderNode<TTask> {
  hub: ProviderHub<TTask, TRunner>;
  path: string;
  kind: 'github-actions' = 'github-actions';
  leaseMs = 60 * MIN; // counted from the run's claim; the job itself times out at 45–55 minutes
  repo: string;
  workflow: string;
  ref: string;
  max: number;
  visibility: RepoVisibility | null;
  pool: GitHubActionsPoolConfig | null;
  group: string;

  constructor(spec: ProviderSpec, hub: ProviderHub<TTask, TRunner>, path: string) {
    if (!spec.repo) throw new Error('github-actions provider needs "repo" (owner/name of the runner repository)');
    this.hub = hub;
    this.path = path;
    this.repo = spec.repo;
    this.workflow = spec.workflow || 'review.yml';
    this.ref = spec.ref || 'main';
    this.max = Math.max(1, Number(spec.maxConcurrency ?? 2));
    this.visibility = parseVisibility(spec.visibility);
    this.pool = parsePoolConfig(spec.pool, this.max);
    this.group = this.pool ? `pool:${path}` : '';
  }

  accepts(task: TTask): boolean {
    return matchesVisibility(this.visibility, task.repo_private);
  }

  async offer(task: TTask): Promise<OfferOutcome> {
    if (!this.accepts(task)) return 'unavailable';
    if (!this.pool) {
      if (this.hub.inflight(this.path) >= this.max) return 'wait';
      try {
        await this.hub.dispatchWorkflow(task, this.path, this as unknown as GitHubActions);
        return 'assigned';
      } catch (e) {
        this.hub.notify(`could not start the review workflow in ${this.repo}: ${e instanceof Error ? e.message : String(e)}`, `dispatch:${this.path}`);
        return 'unavailable';
      }
    }

    // Warm pool mode: assign immediately to an already-warm WS runner in this pool's group when free.
    if (this.hub.inflight(this.path) >= this.max) return 'wait';
    const runner = this.hub.freeRunner(this.group);
    if (runner) {
      await this.hub.assignToRunner(task, this.path, runner);
      return 'assigned';
    }

    const connected = this.hub.runnerCount(this.group);
    const booting = this.hub.bootingWorkers ? this.hub.bootingWorkers(this.path) : 0;
    const totalWorkers = connected + booting;
    const demand = this.hub.notePoolDemand ? this.hub.notePoolDemand(this.path) : 1;

    if (demand > booting && totalWorkers < this.max) {
      if (this.hub.isPoolBootBackedOff?.(this.path)) {
        return totalWorkers === 0 ? 'unavailable' : 'wait';
      }
      if (!this.hub.dispatchPoolWorker) {
        return totalWorkers === 0 ? 'unavailable' : 'wait';
      }
      try {
        await this.hub.dispatchPoolWorker(this.path, this as unknown as GitHubActions);
      } catch (e) {
        this.hub.notify(`could not start the pool workflow in ${this.repo}: ${e instanceof Error ? e.message : String(e)}`, `dispatch:${this.path}`);
        if (totalWorkers === 0) return 'unavailable';
      }
    }
    return 'wait';
  }

  fail(): boolean { return false; }
}

// Reviews in the Worker itself from the diff alone (GitHub API + a model API call). Needs the
// model API key (see worker/src/llm.ts for providers and their keys); without it, unavailable.
export class InWorker<TTask extends SchedulableTask = SchedulableTask, TRunner = unknown> implements ProviderNode<TTask> {
  hub: ProviderHub<TTask, TRunner>;
  path: string;
  kind: 'worker' = 'worker';
  leaseMs = 15 * MIN;
  model: string;
  max: number;
  maxDiffBytes: number;
  visibility: RepoVisibility | null;

  constructor(spec: ProviderSpec, hub: ProviderHub<TTask, TRunner>, path: string) {
    this.hub = hub;
    this.path = path;
    this.model = spec.model || 'claude-sonnet-5-5';
    this.max = Number(spec.maxConcurrency ?? 2);
    this.maxDiffBytes = Number(spec.maxDiffKB ?? 300) * 1024;
    this.visibility = parseVisibility(spec.visibility);
  }

  accepts(task: TTask): boolean {
    return matchesVisibility(this.visibility, task.repo_private);
  }

  async offer(task: TTask): Promise<OfferOutcome> {
    if (!this.accepts(task)) return 'unavailable';
    const mEnv = this.hub.modelEnv ? this.hub.modelEnv() : this.hub.env;
    if (!modelKeys(this.model, mEnv)) return 'unavailable';
    if (this.hub.inflight(this.path) >= this.max) return 'wait';
    await this.hub.reviewInWorker(task, this.path, this as unknown as InWorker);
    return 'assigned';
  }

  fail(): boolean { return false; }
}

// Tries its providers in order. Moves to the next one when the current one is unavailable, has kept
// the task waiting longer than `after` seconds, or failed it (a retry goes to the next provider).
export class Cascade<TTask extends SchedulableTask = SchedulableTask, TRunner = unknown> implements ProviderNode<TTask> {
  hub: ProviderHub<TTask, TRunner>;
  path: string;
  kind: 'cascade' = 'cascade';
  after: number;
  children: ProviderNode<TTask>[];

  constructor(spec: ProviderSpec, hub: ProviderHub<TTask, TRunner>, path: string) {
    if (!Array.isArray(spec.providers) || !spec.providers.length) throw new Error('cascade provider needs "providers"');
    this.hub = hub;
    this.path = path;
    this.after = Number(spec.after ?? 180) * 1000;
    this.children = spec.providers.map((s, i) => buildProvider(s, hub, `${path}.${i}`));
  }

  private isEligible(child: ProviderNode<TTask>, task: TTask): boolean {
    return !child.accepts || child.accepts(task);
  }

  private nextEligible(task: TTask, fromIndex: number): number {
    for (let i = Math.max(0, fromIndex); i < this.children.length; i++) {
      if (this.isEligible(this.children[i]!, task)) return i;
    }
    return -1;
  }

  accepts(task: TTask): boolean {
    return this.nextEligible(task, 0) !== -1;
  }

  stage(task: TTask): CascadeStage {
    const st = task.sched[this.path];
    if (st && st.i >= 0 && st.i < this.children.length && this.isEligible(this.children[st.i]!, task)) {
      return st;
    }
    const first = this.nextEligible(task, st ? st.i + 1 : 0);
    if (first !== -1) return { i: first, since: task.updated_at || Date.now() };
    const fallback = this.nextEligible(task, 0);
    return { i: fallback !== -1 ? fallback : 0, since: task.updated_at || Date.now() };
  }

  async offer(task: TTask): Promise<OfferOutcome> {
    const now = Date.now();
    if (!this.accepts(task)) return 'unavailable';
    let st = this.stage(task);
    for (;;) {
      task.sched[this.path] = st; // before the offer: a child that takes the task saves it with this stage
      const r = await this.children[st.i]!.offer(task);
      if (r === 'assigned') return r;
      const next = this.nextEligible(task, st.i + 1);
      if (next !== -1 && (r === 'unavailable' || now - st.since >= this.after)) {
        st = { i: next, since: now };
        continue;
      }
      task.sched[this.path] = st;
      return r;
    }
  }

  fail(task: TTask, providerPath: string): boolean {
    const st = this.stage(task);
    const child = this.children[st.i]!;
    if (providerPath !== child.path && !providerPath.startsWith(child.path + '.')) return false;
    if (child.fail(task, providerPath)) return true; // a nested cascade moved on
    const next = this.nextEligible(task, st.i + 1);
    if (next === -1) return false;
    task.sched[this.path] = { i: next, since: Date.now() };
    return true;
  }
}
