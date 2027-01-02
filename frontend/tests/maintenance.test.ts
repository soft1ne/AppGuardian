import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { readFileSync, readdirSync } from 'node:fs';
import { createPinia, setActivePinia } from 'pinia';
import { Notify, Quasar } from 'quasar';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Component } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { i18n } from '../src/i18n';
import ActionDetail from '../src/pages/ActionDetail.vue';
import Alerts from '../src/pages/Alerts.vue';
import ApplicationPlan from '../src/pages/ApplicationPlan.vue';
import ApplicationVersions from '../src/pages/ApplicationVersions.vue';
import CiAccess from '../src/pages/CiAccess.vue';
import { routes } from '../src/router';
import { useSession } from '../src/stores/session';

vi.stubGlobal('ResizeObserver', class { observe(): void {} unobserve(): void {} disconnect(): void {} });
const ORG = '01800000-0000-7000-8000-000000000001';
const ID = '01800000-0000-7000-8000-000000000002';
const T = '2027-01-01T10:00:00Z';
const DIGEST = `sha256:${'d'.repeat(64)}`;
const fetchMock = vi.fn<typeof fetch>();
beforeEach(() => { setActivePinia(createPinia()); vi.stubGlobal('fetch', fetchMock); fetchMock.mockReset(); document.cookie = 'XSRF-TOKEN=abc; path=/'; });

function signIn(role: 'owner' | 'viewer'): void {
  const session = useSession();
  session.identity = { user: { id: ID, email: 'x@example.test' }, organizations: [{ id: ORG, slug: 'a', name: 'A', role }] };
  session.organizationId = ORG;
}
function serve(answers: Record<string, unknown>): void {
  fetchMock.mockImplementation(async (url) => {
    const path = String(url).split('?')[0] ?? '';
    const match = Object.entries(answers).find(([suffix]) => path.endsWith(suffix));
    return new Response(JSON.stringify({ data: match?.[1] ?? [], meta: { next_cursor: null } }), { status: 200 });
  });
}
async function render(page: Component, props: Record<string, string>): Promise<VueWrapper> {
  const router = createRouter({ history: createMemoryHistory(), routes: routes.map((r) => ({ ...r })) });
  const wrapper = mount(page, { props, global: { plugins: [[Quasar, { plugins: { Notify } }], i18n, router] }, attachTo: document.body });
  await flushPromises();
  return wrapper;
}
const assessment = { state: 'partial', scan_id: ID, observed_at: T, knowledge_updated_at: T, last_scan_failed: false };
const application = { id: ID, slug: 'p', name: 'Portail', source: assessment, build: 'imported', runtime: 'declared', compliance: 'not_evaluated', criticality: 'high', exposure: 'public', owner_user_id: null, version: 1, archived_at: null, created_at: T, updated_at: T };
const action = { id: ID, kind: 'upgrade_package', horizon: 'now', priority: 90, severity: 'critical', rules: ['severity_critical', 'exposed_in_production'], target: { ecosystem: 'npm', name: 'lodash', label: 'lodash', from: ['4.17.15'], to: '4.17.21', complete: false, major: false }, places: [{ scope: 'environment', name: 'production', environment_id: ID, environment_kind: 'prod', component: 'api', versions: ['4.17.15'], evidence: 'declared' }], vulnerabilities: 2, due_at: null, limits: ['some_without_fix'], eligibility: 'eligible', status: 'open', first_seen_at: T, completed_at: null };
const empty = { application_id: ID, computed_at: T, summary: { now: 0, soon: 0, later: 0, not_evaluated: 0 }, actions: [], completed: [], sources: [], environments: [], support: [], not_evaluated: [] };
const show = async (plan: object): Promise<VueWrapper> => { signIn('viewer'); serve({ [`/applications/${ID}`]: application, '/maintenance': { ...empty, ...plan } }); return render(ApplicationPlan, { org: ORG, id: ID }); };

describe('plan de maintenance', () => {
  it('dit quoi faire, pourquoi et où, sans vocabulaire interne', async () => {
    const w = await show({ summary: { now: 1, soon: 0, later: 0, not_evaluated: 0 }, actions: [{ ...action, target: { ...action.target, label: '<img src=x>lodash' } }] });
    const text = w.get('[data-testid=horizon-now]').text();
    for (const part of ['Mettre à jour <img src=x>lodash vers 4.17.21', 'La version en production est touchée', 'Production (production / api) : 4.17.15', 'Certaines failles', '2 failles connues']) expect(text).toContain(part);
    expect(text).not.toMatch(/upgrade_package|exposed_in_production|CVE/);
    expect(w.find('img').exists()).toBe(false);
    expect(w.get('[data-testid=headline]').text()).toContain('1 action à faire maintenant');
  });
  it('fait passer une lacune avant une bonne nouvelle, jamais en vert', async () => {
    let w = await show({ summary: { now: 0, soon: 2, later: 0, not_evaluated: 3 }, not_evaluated: [{ code: 'production_unknown', place: null, detail: null }, { code: 'environment_limited', place: 'production / api (deb)', detail: 'combination_not_qualified' }, { code: 'code_inconnu', place: null, detail: null }] });
    expect(w.get('[data-testid=headline]').text()).toContain('3 éléments n\'ont pas pu être évalués');
    for (const part of ['Version en production inconnue', 'format ou outil non qualifié', 'code_inconnu']) expect(w.get('[data-testid=gaps]').text()).toContain(part);
    expect(w.find('[data-tone=positive]').exists()).toBe(false);
    w = await show({});
    expect(w.get('[data-testid=headline]').text()).toContain('ne prouve pas l\'absence de risque');
    expect(w.find('[data-tone=positive]').exists()).toBe(false);
    w = await show({ computed_at: null });
    expect(w.get('[data-testid=headline]').text()).toContain('n\'a pas encore été calculé');
  });
  it('ne demande pas de mettre à jour quand aucune correction n\'existe', async () => {
    const w = await show({ summary: { now: 0, soon: 1, later: 0, not_evaluated: 0 }, actions: [{ ...action, horizon: 'soon', rules: ['severity_critical', 'no_fix_published'], target: { ...action.target, to: null }, eligibility: 'no_fix_known' }] });
    expect(w.get('[data-testid=action]').text()).toContain('Surveiller lodash : aucune correction publiée');
  });
  it('distingue version du code, version en ligne et version inconnue', async () => {
    const service = { component: 'api', subject: 'image', image: 'r/api', reference: DIGEST, version: 'v1', evidence: 'declared', deployed_at: T, evaluation: null, state: 'missing', matches_source: false };
    const w = await show({ sources: [{ resource_id: ID, name: 'equipe/portail', commit: 'a'.repeat(40), state: 'partial', observed_at: T, evaluation: null }], environments: [{ id: ID, slug: 'production', kind: 'prod', state: 'known', services: [service], open_exposures: {} }, { id: ORG, slug: 'recette', kind: 'staging', state: 'unknown', services: [], open_exposures: {} }],
      support: [{ product: 'nodejs', label: 'Node.js', version: '20', cycle: '20', state: 'ended', eol_at: '2026-04-30', estimated: false, reason: null, latest: '20.20.1', places: ['production / api'], catalogue_updated_at: T, evaluated_at: T }, { product: 'go', label: 'Go', version: '1.27', cycle: '1.27', state: 'unknown', eol_at: null, estimated: false, reason: 'date_unknown', latest: null, places: [], catalogue_updated_at: T, evaluated_at: T }] });
    const versions = w.get('[data-testid=used-versions]').text();
    for (const part of ['Code de equipe/portail', 'aaaaaaaaaaaa', 'différente du dernier code analysé', 'Déclaré', 'Jamais évaluée', 'Version en ligne inconnue']) expect(versions).toContain(part);
    const support = w.get('[data-testid=support]');
    expect(support.text()).toMatch(/Node\.js 20.*Terminé.*30 avril 2026.*Go 1\.27.*Inconnu.*pas de date annoncée/);
    expect(support.find('[data-tone=positive]').exists()).toBe(false);
  });
  it('donne à l\'expert les preuves et annonce qu\'aucune correction n\'est produite', async () => {
    signIn('viewer');
    serve({ [`/maintenance-actions/${ID}`]: { ...action, application_id: ID, application_name: 'Portail', repositories: [], problems_truncated: true, problems: [{ advisory: 'CVE-2026-0001', title: 'SYNTHETIC', severity: 'critical', fixed_versions: ['4.17.21'], finding_id: ID, places: ['production / api'] }, { advisory: 'CVE-2026-0002', title: null, severity: 'unknown', fixed_versions: [], finding_id: null, places: ['production / api'] }] } });
    const w = await render(ActionDetail, { org: ORG, id: ID });
    for (const part of ['exposed_in_production', '4.17.21', 'ne corrige pas toutes', 'Liste tronquée', 'Aucun connu', 'Inconnue']) expect(w.text()).toContain(part);
    expect(w.get('[data-testid=eligibility]').text()).toContain('Rien n\'est modifié sans l\'accord');
    expect(w.find('button').exists()).toBe(false);
  });
});

describe('versions en ligne', () => {
  const routesOf = (extra: object = {}) => ({ [`/applications/${ID}`]: application, '/maintenance': { ...empty, sources: [{ resource_id: ID, name: 'x', commit: 'a'.repeat(40), state: 'partial', observed_at: T, evaluation: null }] }, '/environments': [{ id: ID, application_id: ID, zone_id: ID, slug: 'production', kind: 'prod', created_at: T }], ...extra });
  it('déclare le dernier commit analysé, avec une clé d\'idempotence', async () => {
    signIn('owner');
    serve(routesOf());
    const w = await render(ApplicationVersions, { org: ORG, id: ID });
    await w.findAll('button').find((b) => b.text() === 'Déclarer une version')?.trigger('click');
    await flushPromises();
    const dialog = document.querySelector('.q-dialog form') as HTMLFormElement;
    [...dialog.querySelectorAll('button')].find((b) => b.textContent?.includes('dernier commit'))?.click();
    await flushPromises();
    dialog.dispatchEvent(new Event('submit'));
    await vi.waitFor(() => expect(fetchMock.mock.calls.some(([, o]) => o?.method === 'POST')).toBe(true));
    const [url, options] = fetchMock.mock.calls.find(([, o]) => o?.method === 'POST') ?? [];
    expect(String(url)).toMatch(/\/deployments$/);
    expect(JSON.parse(String(options?.body))).toEqual({ environment_id: ID, resources: [{ component: 'app', commit: 'a'.repeat(40) }] });
    expect((options?.headers as Record<string, string>)['Idempotency-Key']).toMatch(/^[0-9a-f-]{36}$/);
    w.unmount();
  });
  it('montre les limites d\'un inventaire importé et masque la déclaration à un lecteur', async () => {
    signIn('viewer');
    const evaluation = { id: ID, origin: 'recalculation', state: 'partial', scanner_version: '0.77.0', knowledge_bundle_id: 'b', knowledge_updated_at: T, evaluated_at: T, limits: ['subject_unverified'], ecosystems: [{ ecosystem: 'generic', state: 'partial', packages: 2, not_evaluated: 2, reasons: ['package_not_recognised'] }] };
    serve(routesOf({ '/imports': [{ id: ID, application_id: ID, image: 'r/api', digest: DIGEST, commit: null, pipeline: null, sha256: 'e'.repeat(64), size_bytes: 1, status: 'accepted', error_code: null, generator: 'syft 1.58.0', spec_version: '1.6', subject_verified: false, evaluation, received_at: T }] }));
    const w = await render(ApplicationVersions, { org: ORG, id: ID });
    for (const part of ['Image annoncée, non vérifiée', 'ne prouve pas de quelle image', 'generic : 0 / 2', 'Évaluée en partie', 'Vérifiez ce qui n\'a pas pu l\'être']) expect(w.text()).toContain(part);
    expect(w.text()).not.toContain('Déclarer une version');
  });
});

describe('alertes et accès CI', () => {
  it('signale une veille arrêtée et permet de la rétablir', async () => {
    signIn('owner');
    const pool = { id: ID, zone_id: ID, name: 'pool', allowed_job_types: ['repository.scan'], max_concurrency: 1, enabled: true, created_at: T };
    serve({ '/watch': { catalogue: null, pools: [{ pool_id: ID, pool_name: 'pool', agents_online: 1, recalculation: 'not_allowed', knowledge_bundle_id: null, knowledge_updated_at: null, stale: false }], scan_interval_hours: 24, email_available: false }, '/notification-preference': { email_enabled: false, minimum_severity: 'high', email_available: false }, '/pools': [pool],
      '/notifications': [{ id: ID, application_id: ID, application_name: 'Portail', kind: 'vulnerability', severity: 'critical', subject: 'CVE-2026-0001', data: { title: '<b>SYNTHETIC</b>', packages: ['lodash'], production: true, fixable: true, inattendu: { a: 1 } }, status: 'open', acknowledged_at: null, created_at: T, closed_at: null }] });
    const w = await render(Alerts, { org: ORG });
    for (const part of ['Aucun catalogue installé', 'Aucune base de vulnérabilités connue', 'non autorisée', 'n\'a pas de serveur d\'envoi']) expect(w.text()).toContain(part);
    expect(w.get('[data-testid=alerts]').text()).toContain('<b>SYNTHETIC</b>');
    expect(w.find('[data-tone=positive]').exists()).toBe(false);
    await w.findAll('button').find((b) => b.text() === 'Autoriser')?.trigger('click');
    await flushPromises();
    const [, options] = fetchMock.mock.calls.find(([, o]) => o?.method === 'PATCH') ?? [];
    expect(JSON.parse(String(options?.body))).toEqual({ allowed_job_types: ['repository.scan', 'sbom.rescan'] });
  });
  it('n\'affiche le jeton de CI qu\'à sa création', async () => {
    signIn('owner');
    serve({ '/machine-tokens': [{ id: ID, name: 'ci', application_id: ID, application_name: 'Portail', pool_id: ID, abilities: ['sbom.write', 'deployment.write'], token: null, status: 'active', last_used_at: null, expires_at: T, created_at: T }], '/applications': [application], '/pools': [{ id: ID, name: 'pool' }] });
    const w = await render(CiAccess, { org: ORG });
    expect(w.get('[data-testid=tokens]').text()).toContain('Envoyer un inventaire, Annoncer un déploiement');
    expect(w.get('[data-testid=example]').text()).toContain('$APPGUARDIAN_TOKEN');
    expect(w.html()).not.toContain('agc_');
  });
});

// Un code affiché brut serait incompréhensible : chaque code que le serveur ou l'agent peut produire a son libellé.
describe('libellés', () => {
  const root = `${process.cwd()}/../`;
  const sources = (dir: string): string => readdirSync(`${root}${dir}`).filter((f) => /\.(php|go)$/.test(f) && !f.endsWith('_test.go')).map((f) => readFileSync(`${root}${dir}/${f}`, 'utf8')).join('\n');
  const codes = (text: string, pattern: RegExp): string[] => [...new Set([...text.matchAll(pattern)].map((m) => m[1] as string))];
  const missing = (group: string, list: string[]): string[] => list.filter((c) => !i18n.global.te(`${group}.${c}`));
  it('couvre les codes produits', () => {
    const maintenance = sources('backend/app/Domain/Maintenance');
    const gaps = codes(maintenance, /\$add\('([a-z_]+)'/g);
    const rules = codes(maintenance, /\$rules\[\] = '([a-z_]+)'/g);
    const unknown = codes(maintenance, /\$unknown\('([a-z_]+)'/g);
    const limits = [...codes(maintenance, /\['limits'\]\[\] = '([a-z_]+)'/g), ...codes(sources('backend/app/Domain/Evaluation'), /(?:limits|reasons)\[\] = '([a-z_]+)'/g), ...codes(readFileSync(`${root}backend/app/Domain/Deployment/ExposureReconciler.php`, 'utf8'), /=> '([a-z]+_[a-z_]+)',/g)];
    const agent = codes(readFileSync(`${root}agent/internal/scan/sbom.go`, 'utf8'), /"((?:identity|package|python_name|source_package|version)_[a-z_]+)"/g);
    expect([gaps.length, rules.length, unknown.length, limits.length, agent.length].every((n) => n >= 4)).toBe(true);
    expect(missing('gap', gaps)).toEqual([]);
    expect(missing('rule', [...rules, 'severity_low', 'severity_critical', 'severity_unknown', 'support_ended', 'support_ends_within_90_days', 'support_ends_within_a_year', 'secret_in_code'])).toEqual([]);
    expect(missing('limit', [...unknown, ...limits, ...agent.filter((c) => !['python_name_forms', 'python_names_not_evaluated'].includes(c))])).toEqual([]);
  });
});
