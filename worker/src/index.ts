// Worker entry: GitHub App webhooks in, runners' WebSockets and task API, cron reconciliation.
import { hmacHex, safeEqual, settings, type WorkerEnvVars } from './util.ts';
import { handleSetup, isSetupEnabled } from './setup.ts';
import { canRouteAdmin, handleAdmin } from './admin.ts';
import { eventTask, type GitHubWebhookPayload, type WebhookTask } from './events.ts';
export { eventTask, type GitHubWebhookPayload, type WebhookTask } from './events.ts';
export { Hub, type WorkerEnv } from './hub.ts';
import type { WorkerEnv } from './hub.ts';

const hub = (env: WorkerEnv): DurableObjectStub => env.HUB.get(env.HUB.idFromName('main'));
const bearer = (req: Request, env: WorkerEnvVars): boolean => safeEqual((req.headers.get('authorization') || '').replace(/^Bearer\s+/i, ''), env.RUNNER_TOKEN || '');

export default {
  async fetch(req: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === '/webhook' && req.method === 'POST') {
      const body = await req.arrayBuffer();
      const want = 'sha256=' + await hmacHex(env.GITHUB_WEBHOOK_SECRET || '', body);
      if (!safeEqual(req.headers.get('x-hub-signature-256') || '', want)) return new Response('bad signature', { status: 401 });
      const event = req.headers.get('x-github-event') || '';
      if (event === 'ping') return new Response('pong');
      let payload: GitHubWebhookPayload;
      try { payload = JSON.parse(new TextDecoder().decode(body)) as GitHubWebhookPayload; } catch { return new Response('bad json', { status: 400 }); }
      const task = eventTask(event, payload, settings(env), { deferAuthorFilter: true });
      if (!task) return new Response(null, { status: 204 });
      task.delivery = req.headers.get('x-github-delivery') || '';
      return hub(env).fetch('https://hub/event', { method: 'POST', body: JSON.stringify(task) });
    }
    if (p === '/connect' && req.headers.get('upgrade')?.toLowerCase() === 'websocket') return hub(env).fetch(new Request('https://hub/connect', req));
    if (/^\/tasks\/\d+\/(claim|result)$/.test(p) && req.method === 'POST') {
      if (!bearer(req, env)) return new Response('unauthorized', { status: 401 });
      return hub(env).fetch('https://hub' + p, { method: 'POST', body: await req.text() });
    }
    if ((p === '/status' || p === '/reconcile') && bearer(req, env)) return hub(env).fetch('https://hub' + p, { method: 'POST' });
    if ((p === '/setup' || p === '/setup/callback') && isSetupEnabled(env)) return handleSetup(req, env);
    if ((p === '/admin' || p.startsWith('/admin/')) && canRouteAdmin(env)) return handleAdmin(req, env, hub(env));
    if (p === '/' && req.method === 'GET') return new Response('ok');
    return new Response('not found', { status: 404 });
  },

  async scheduled(_event: ScheduledController, env: WorkerEnv, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(hub(env).fetch('https://hub/reconcile', { method: 'POST' }));
  },
};
