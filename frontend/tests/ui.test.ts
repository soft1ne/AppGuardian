import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { Quasar } from 'quasar';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { effectScope, type Component } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { i18n } from '../src/i18n';
import ApplicationDetail from '../src/pages/ApplicationDetail.vue';
import JobDetail from '../src/pages/JobDetail.vue';
import Overview from '../src/pages/Overview.vue';
import { routes } from '../src/router';
import { api, ApiError } from '../src/services/api';
import { toneOf } from '../src/services/format';
import { usePolling } from '../src/services/poll';
import { useSession } from '../src/stores/session';

const ORG = '01800000-0000-7000-8000-000000000001';
const ID = '01800000-0000-7000-8000-000000000002';
const T = '2027-01-01T10:00:00Z';
const reply = (status: number, body: unknown) => new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const fetchMock = vi.fn<typeof fetch>();
beforeEach(() => { setActivePinia(createPinia()); vi.stubGlobal('fetch', fetchMock); fetchMock.mockReset(); document.cookie = 'XSRF-TOKEN=abc%3D; path=/'; });
afterEach(() => { vi.useRealTimers(); });

async function render(page: Component, props: Record<string, string>): Promise<VueWrapper> {
  const router = createRouter({ history: createMemoryHistory(), routes: routes.map((r) => ({ ...r })) });
  const wrapper = mount(page, { props, global: { plugins: [Quasar, i18n, router] } });
  await flushPromises();
  return wrapper;
}
function signIn(role: 'owner' | 'viewer'): void {
  const session = useSession();
  session.identity = { user: { id: ID, email: 'x@example.test' }, organizations: [{ id: ORG, slug: 'a', name: 'A', role }] };
  session.organizationId = ORG;
}

describe('présentation du risque', () => {
  it("n'affiche jamais un état inconnu comme favorable", () => {
    for (const status of ['unknown', 'not_evaluated', 'pending', 'never_seen', 'cancelled', '', 'nouveau_statut']) expect(toneOf(status)).toBe('neutral');
    expect(toneOf('offline')).toBe('warning');
  });
  it('annonce explicitement que rien n’est évalué', async () => {
    signIn('viewer');
    fetchMock.mockResolvedValueOnce(reply(200, { data: { applications: 2, environments: 1, agents: { online: 0, offline: 1, revoked: 0 }, jobs: { failed: 1 }, assessment: 'not_evaluated' } }));
    const w = await render(Overview, { org: ORG });
    expect(w.get('[data-testid=assessment]').text()).toContain('non évalués');
    expect(w.find('[data-tone=positive]').exists()).toBe(false);
  });
  it('sépare source, build et runtime, et signale le runtime non observé', async () => {
    signIn('viewer');
    fetchMock.mockImplementation(async (url) => String(url).includes('environments') ? reply(200, { data: [], meta: { next_cursor: null } })
      : reply(200, { data: { id: ID, slug: 'p', name: '<img src=x onerror=alert(1)>', criticality: 'high', exposure: 'unknown', owner_user_id: null, version: 1, archived_at: null, created_at: T, updated_at: T } }));
    const w = await render(ApplicationDetail, { org: ORG, id: ID });
    expect(w.get('[data-testid=scope-runtime]').text()).toContain('Non observé');
    expect(w.get('[data-testid=scope-source]').text()).toContain('Non évalué');
    expect(w.find('img').exists()).toBe(false);
  });
});

describe('missions', () => {
  const attempt = (generation: number, status: string, agent: string) => ({ id: ID, agent_id: ID, agent_name: agent, generation, status, phase: null, progress: null, claimed_at: T, started_at: T, last_heartbeat_at: null, lease_expires_at: T, hard_deadline_at: T, finished_at: T, error_code: status === 'expired' ? 'WORKER_LOST' : null, error_detail: null });
  const job = { id: ID, pool_id: ID, application_id: null, type: 'repository.scan', status: 'running', priority: 0, attempts_count: 2, max_attempts: 3, lease_generation: 2, timeout_seconds: 900, available_at: T, cancellation_requested_at: null, completed_at: null, created_at: T };
  it('montre les tentatives et la reprise', async () => {
    signIn('owner');
    fetchMock.mockResolvedValue(reply(200, { data: { ...job, status: 'succeeded', completed_at: T, attempts: [attempt(2, 'succeeded', 'agent-b'), attempt(1, 'expired', 'agent-a')] } }));
    const w = await render(JobDetail, { org: ORG, id: ID });
    expect(w.get('[data-testid=attempts]').text()).toMatch(/agent-b.*Réussie.*agent-a.*Bail expiré.*Agent perdu/s);
    expect(w.text()).not.toContain('Annuler la mission');
  });
  it("masque l'annulation à un lecteur", async () => {
    fetchMock.mockImplementation(async () => reply(200, { data: { ...job, attempts: [] } }));
    signIn('viewer');
    const viewer = await render(JobDetail, { org: ORG, id: ID });
    expect(viewer.text()).not.toContain('Annuler la mission');
    viewer.unmount();
    signIn('owner');
    const owner = await render(JobDetail, { org: ORG, id: ID });
    expect(owner.text()).toContain('Annuler la mission');
    owner.unmount();
  });
});

describe('client API', () => {
  it('envoie le jeton CSRF et reste same-origin', async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { data: {} }));
    await api.cancelJob(ORG, ID, 'motif');
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(url).toBe(`/api/v1/orgs/${ORG}/jobs/${ID}/cancel`);
    expect(init).toMatchObject({ credentials: 'same-origin', redirect: 'error', headers: { 'X-XSRF-TOKEN': 'abc=' } });
  });
  it('réduit les erreurs à un code', async () => {
    fetchMock.mockResolvedValueOnce(reply(409, { code: 'CONFLICT', request_id: ID }));
    await expect(api.overview(ORG)).rejects.toMatchObject({ status: 409, code: 'CONFLICT', requestId: ID });
    fetchMock.mockRejectedValueOnce(new TypeError('network'));
    await expect(api.overview(ORG)).rejects.toBeInstanceOf(ApiError);
  });
});

it('interroge avec recul puis s’arrête', async () => {
  vi.useFakeTimers();
  const step = vi.fn<() => Promise<boolean>>().mockResolvedValueOnce(true).mockRejectedValueOnce(new Error('x')).mockResolvedValue(false);
  const scope = effectScope();
  scope.run(() => usePolling(step, { initial: 1000, max: 1500 }).start());
  await vi.advanceTimersByTimeAsync(1000); expect(step).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(1400); expect(step).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(100); expect(step).toHaveBeenCalledTimes(2);
  await vi.advanceTimersByTimeAsync(60_000); expect(step).toHaveBeenCalledTimes(3);
  scope.stop();
});
