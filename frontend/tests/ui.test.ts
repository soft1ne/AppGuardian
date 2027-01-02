import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { Quasar } from 'quasar';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { effectScope, type Component } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { i18n } from '../src/i18n';
import ApplicationDetail from '../src/pages/ApplicationDetail.vue';
import Connections from '../src/pages/Connections.vue';
import FindingDetail from '../src/pages/FindingDetail.vue';
import Findings from '../src/pages/Findings.vue';
import JobDetail from '../src/pages/JobDetail.vue';
import Overview from '../src/pages/Overview.vue';
import ScanDetail from '../src/pages/ScanDetail.vue';
import { routes } from '../src/router';
import { api, ApiError } from '../src/services/api';
import { toneOf } from '../src/services/format';
import { usePolling } from '../src/services/poll';
import { useSession } from '../src/stores/session';

// jsdom ne mesure rien : Quasar demande cet observateur pour ses onglets.
vi.stubGlobal('ResizeObserver', class { observe(): void {} unobserve(): void {} disconnect(): void {} });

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

/** Réponses par fin de chemin ; toute autre collection est vide. */
function serve(routes: Record<string, unknown>): void {
  fetchMock.mockImplementation(async (url) => {
    const path = String(url).split('?')[0] ?? '';
    const match = Object.entries(routes).find(([suffix]) => path.endsWith(suffix));
    return reply(200, { data: match?.[1] ?? [], meta: { next_cursor: null } });
  });
}
const assessment = { state: 'not_evaluated', scan_id: null, observed_at: null, knowledge_updated_at: null, last_scan_failed: false };
const application = { id: ID, slug: 'p', name: 'Portail', source: assessment, build: 'not_observed', runtime: 'not_observed', compliance: 'not_evaluated', criticality: 'high', exposure: 'unknown', owner_user_id: null, version: 1, archived_at: null, created_at: T, updated_at: T };
const resource = { id: ID, connection_id: ID, type: 'repository', project_key: '42', display_name: 'equipe/portail', role: 'backend', default_ref: 'refs/heads/main', assessment, created_at: T };
const counts = { libraries: 0, platforms: 0, cve: 0, secret: 0, new: 0, resolved: 0, unknown: 0 };
const scan = { id: ID, application_id: ID, resource_id: ID, resource_name: 'equipe/portail', job_id: ID, job_status: 'succeeded', requested_ref: 'refs/heads/main', profile: 'source-standard-v1', status: 'ingested', completeness: 'partial', compliance: 'not_evaluated', error_code: null, snapshot_id: ID, commit: 'a'.repeat(40), observed_at: T, created_at: T, warnings: [] as string[], scanners: [] as unknown[], counts, artifacts: [] as unknown[] };
const finding = { id: ID, application_id: ID, application_name: 'Portail', resource_id: ID, resource_name: 'equipe/portail', source_ref: 'refs/heads/main', class: 'cve', rule_id: 'CVE-2026-0001', aliases: [], title: 'SYNTHETIC', severity: 'high', status: 'open', component: { ecosystem: 'npm', name: 'lodash', version: '1.0.0', purl: null }, location: 'package-lock.json', line: null, fixed_versions: ['1.0.1'], last_state: 'present', last_reason: null, knowledge_updated_at: T, first_seen_at: T, last_seen_at: T, resolved_at: null };

describe('présentation du risque', () => {
  it("n'affiche jamais un état inconnu comme favorable", () => {
    for (const status of ['unknown', 'not_evaluated', 'pending', 'never_seen', 'cancelled', '', 'nouveau_statut']) expect(toneOf(status)).toBe('neutral');
    expect(toneOf('offline')).toBe('warning');
  });
  it('annonce explicitement que rien n’est évalué', async () => {
    signIn('viewer');
    fetchMock.mockResolvedValueOnce(reply(200, { data: { applications: 2, environments: 1, agents: { online: 0, offline: 1, revoked: 0 }, jobs: { failed: 1 }, compliance: 'not_evaluated', sources: { not_evaluated: 2 }, findings: { cve: {}, secret: 0 }, storage: { used_bytes: 0, quota_bytes: 1 } } }));
    const w = await render(Overview, { org: ORG });
    expect(w.get('[data-testid=assessment]').text()).toContain('non évaluée');
    expect(w.text()).toContain('Vérifiez la couverture');
    expect(w.find('[data-tone=positive]').exists()).toBe(false);
  });
  it('sépare source, build et runtime, et signale le runtime non observé', async () => {
    signIn('viewer');
    serve({ [`/applications/${ID}`]: { ...application, name: '<img src=x onerror=alert(1)>' } });
    const w = await render(ApplicationDetail, { org: ORG, id: ID });
    expect(w.get('[data-testid=scope-runtime]').text()).toContain('Non observé');
    expect(w.get('[data-testid=scope-build]').text()).toContain('Non observé');
    expect(w.get('[data-testid=scope-source]').text()).toContain('Non évalué');
    expect(w.get('[data-testid=compliance]').text()).toContain('Non évaluée');
    expect(w.find('img').exists()).toBe(false);
  });
});

describe('missions', () => {
  const attempt = (generation: number, status: string, agent: string) => ({ id: ID, agent_id: ID, agent_name: agent, generation, status, phase: null, progress: null, claimed_at: T, started_at: T, last_heartbeat_at: null, lease_expires_at: T, hard_deadline_at: T, finished_at: T, error_code: status === 'expired' ? 'WORKER_LOST' : null, error_detail: null });
  const job = { id: ID, pool_id: ID, application_id: null, type: 'repository.scan', status: 'running', priority: 0, attempts_count: 2, max_attempts: 3, lease_generation: 2, max_deliveries: 10, timeout_seconds: 900, available_at: T, cancellation_requested_at: null, completed_at: null, created_at: T };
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

describe('analyses', () => {
  it('distingue mission réussie, analyse partielle et conformité non évaluée', async () => {
    signIn('owner');
    const run = { name: 'trivy', version: '0.77.0', status: 'partial', error_code: 'KNOWLEDGE_STALE', ecosystems: ['npm'], unsupported: ['conan'], bundle_id: 'x', knowledge_updated_at: T, stale: true };
    serve({ [`/scans/${ID}`]: { ...scan, warnings: ['submodule_skipped', 'code_inconnu'], scanners: [run, { ...run, name: 'eol', status: 'unsupported', error_code: 'KNOWLEDGE_MISSING', stale: false }] } });
    const w = await render(ScanDetail, { org: ORG, id: ID });
    expect(w.get('[data-testid=axis-job] [data-tone]').attributes('data-tone')).toBe('positive');
    expect(w.get('[data-testid=axis-coverage]').text()).toContain('Partielle');
    expect(w.get('[data-testid=axis-coverage] [data-tone]').attributes('data-tone')).toBe('warning');
    expect(w.get('[data-testid=axis-compliance] [data-tone]').attributes('data-tone')).toBe('neutral');
    expect(w.get('[data-testid=scanners]').text()).toMatch(/conan.*Périmé.*Non évalué/s);
    // Un avertissement non traduit reste visible plutôt que masqué.
    expect(w.get('[data-testid=limits]').text()).toMatch(/Sous-modules.*code_inconnu/s);
  });
  it('n’affiche ni résultat ni couverture quand l’enregistrement est refusé', async () => {
    signIn('viewer');
    serve({ [`/scans/${ID}`]: { ...scan, status: 'rejected', completeness: null, error_code: 'COVERAGE_INCONSISTENT' } });
    const w = await render(ScanDetail, { org: ORG, id: ID });
    expect(w.get('[data-testid=no-result]').text()).toContain('Couverture déclarée incohérente');
    expect(w.get('[data-testid=axis-coverage]').text()).toContain('Inconnue');
    expect(w.find('[data-testid=counts]').exists()).toBe(false);
  });
  it('ne présente jamais un zéro comme un résultat quand l’outil a échoué', async () => {
    signIn('viewer');
    const tool = (name: string, status: string) => ({ ...(scan.scanners[0] as object), name, status, ecosystems: ['npm'], unsupported: [] });
    serve({ [`/scans/${ID}`]: { ...scan, scanners: [tool('syft', 'partial'), tool('trivy', 'error'), tool('gitleaks', 'complete')], counts: { ...scan.counts, libraries: 3, cve: 0, secret: 0 } } });
    const w = await render(ScanDetail, { org: ORG, id: ID });
    const values = w.findAll('[data-testid=counts] dd').map((d) => d.text());
    expect([values[0], values[2], values[3]]).toEqual(['3, couverture partielle', 'Non évalué', '0']);
    expect(w.findAll('[data-testid=scanners] tbody tr')[1]?.text()).not.toContain('npm');
  });
  it('réserve le téléchargement des preuves brutes', async () => {
    const artifacts = [{ id: ID, kind: 'sbom', size_bytes: 2048, sha256: 'b'.repeat(64), available: true }, { id: ORG, kind: 'inventory', size_bytes: 1, sha256: 'c'.repeat(64), available: false }];
    serve({ [`/scans/${ID}`]: { ...scan, artifacts } });
    signIn('viewer');
    expect((await render(ScanDetail, { org: ORG, id: ID })).find(`a[href*="/artifacts/"]`).exists()).toBe(false);
    signIn('owner');
    const owner = await render(ScanDetail, { org: ORG, id: ID });
    expect(owner.findAll(`a[href*="/artifacts/"]`)).toHaveLength(1);
    expect(owner.text()).toContain('Supprimé après sa durée de conservation');
  });
  it('affiche chaque état de la source avec son explication, seul le complet étant favorable', async () => {
    signIn('viewer');
    for (const [state, text, tone] of [['not_evaluated', 'rien ne peut être conclu', 'neutral'], ['error', 'rien ne peut être conclu', 'negative'], ['stale', 'peuvent manquer', 'warning'], ['partial', 'pas été couverts', 'warning'], ['complete', 'ne signifie pas absence de risque', 'positive']] as const) {
      serve({ [`/applications/${ID}`]: { ...application, source: { ...assessment, state, last_scan_failed: state === 'partial' } } });
      const w = await render(ApplicationDetail, { org: ORG, id: ID });
      expect(w.get('[data-testid=scope-source]').text()).toContain(text);
      expect(w.get('[data-testid=scope-source] [data-tone]').attributes('data-tone')).toBe(tone);
      expect(w.get('[data-testid=scope-source]').text().includes('vient de la précédente')).toBe(state === 'partial');
      w.unmount();
    }
  });
  it('lance une analyse avec le corps et la clé attendus', async () => {
    signIn('owner');
    serve({ [`/applications/${ID}`]: application, '/resources': [resource] });
    const w = await render(ApplicationDetail, { org: ORG, id: ID });
    await w.get('[data-testid=resources] button').trigger('click');
    await flushPromises();
    const call = fetchMock.mock.calls.find(([url, init]) => String(url).endsWith('/scans') && init?.method === 'POST');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ resource_id: ID });
    expect((call?.[1]?.headers as Record<string, string>)['Idempotency-Key']).toMatch(/^[0-9a-f-]{36}$/);
    w.unmount();
    signIn('viewer');
    expect((await render(ApplicationDetail, { org: ORG, id: ID })).text()).not.toContain('Lancer une analyse');
  });
});

describe('constats', () => {
  it('affiche composant, correctif et gravité inconnue sans la minimiser', async () => {
    signIn('viewer');
    serve({ '/findings': [finding, { ...finding, id: ORG, class: 'secret', rule_id: 'generic-api-key', severity: 'unknown', component: null, title: null, location: 'src/a.js', line: 3, fixed_versions: [] }] });
    const text = (await render(Findings, { org: ORG })).get('[data-testid=findings]').text();
    expect(text).toMatch(/CVE-2026-0001.*lodash.*1\.0\.1.*Inconnue.*src\/a\.js:3/s);
  });
  it('ne présente pas une liste vide comme une preuve', async () => {
    signIn('viewer');
    serve({});
    expect((await render(Findings, { org: ORG })).text()).toContain('ne prouve pas');
  });
  it('explique un constat sans conclusion et un secret résolu', async () => {
    signIn('viewer');
    serve({ [`/findings/${ID}`]: { ...finding, last_state: 'unknown', last_reason: 'scanner_error' } });
    const unknown = await render(FindingDetail, { org: ORG, id: ID });
    expect(unknown.get('[data-testid=last-unknown]').text()).toContain('n\'a pas abouti');
    expect(unknown.get('[data-testid=finding-status]').text()).toContain('Ouvert');
    serve({ [`/findings/${ID}`]: { ...finding, class: 'secret', component: null, status: 'resolved', resolved_at: T } });
    expect((await render(FindingDetail, { org: ORG, id: ID })).get('[data-testid=secret-notice]').text()).toContain('révoquez-le');
  });
});

describe('connexions', () => {
  const connection = { id: ID, name: 'gitlab-int', type: 'gitlab', zone_id: ID, pool_id: ID, base_url: 'https://gitlab.synthetic.test', status: 'unverified', error_code: null, agents_ready: 0, job_id: null, job_status: null, verification: null, last_verified_at: null, created_at: T };
  it('fournit la configuration de l’agent sans jamais demander le jeton', async () => {
    signIn('owner');
    serve({ '/connections': [connection], '/pools': [{ id: ID, zone_id: ID, name: 'p', enabled: true, allowed_job_types: ['connection.verify', 'repository.scan'], max_concurrency: 1, created_at: T }] });
    const w = await render(Connections, { org: ORG });
    const config = w.get('[data-testid=agent-config]').text();
    expect(config).toContain('allowed_connections: ["gitlab-int"]');
    expect(config).toContain(`id: ${ID}`);
    expect(config).toContain('host: "gitlab.synthetic.test"');
    expect(w.find('input[type=password]').exists()).toBe(false);
    expect(w.text()).toContain('Aucun agent en ligne');
    w.unmount();
  });
  it('propose GitHub avec un jeton à droits fins, ou aucun pour un dépôt public', async () => {
    signIn('owner');
    serve({ '/connections': [{ ...connection, name: 'gh', type: 'github', base_url: 'https://github.com' }], '/pools': [] });
    const w = await render(Connections, { org: ORG });
    const config = w.get('[data-testid=agent-config]').text();
    expect(config).toContain('provider: github');
    expect(config).toContain('host: "github.com"');
    expect(w.text()).toContain('Contents : Read-only');
    expect(w.text()).toContain('aucun jeton n\'est nécessaire');
    w.unmount();
  });
  it('signale un jeton capable d’écrire', async () => {
    signIn('owner');
    serve({ '/connections': [{ ...connection, status: 'verified', agents_ready: 1, last_verified_at: T, verification: { host: 'gitlab.synthetic.test', provider_version: '18.0.0', token: { scopes: ['api'], expires_at: null, write_access: 'present' }, projects: [{ project_key: '42', path: 'equipe/portail', default_branch: 'main' }], patterns: [], warnings: ['token_can_write'] } }] });
    const w = await render(Connections, { org: ORG });
    expect(w.text()).toMatch(/Écriture possible.*equipe\/portail.*lecture seule/s);
    w.unmount();
  });
});
