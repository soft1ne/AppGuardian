import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { Quasar } from 'quasar';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Component } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { i18n } from '../src/i18n';
import { corrections } from '../src/i18n-corrections';
import type { Remediation } from '../src/services/api';
import ActionDetail from '../src/pages/ActionDetail.vue';
import ApplicationCorrections from '../src/pages/ApplicationCorrections.vue';
import CorrectionDetail from '../src/pages/CorrectionDetail.vue';
import CorrectionRules from '../src/pages/CorrectionRules.vue';
import { routes } from '../src/router';
import { useSession } from '../src/stores/session';

vi.stubGlobal('ResizeObserver', class { observe(): void {} unobserve(): void {} disconnect(): void {} });
Element.prototype.animate = vi.fn(() => ({ cancel: () => undefined, finish: () => undefined, onfinish: null })) as unknown as Element['animate'];
const ORG = '01800000-0000-7000-8000-000000000001';
const ID = '01800000-0000-7000-8000-000000000002';
const T = '2027-01-01T10:00:00Z';
const HASH = 'a'.repeat(64);
const fetchMock = vi.fn<typeof fetch>();
beforeEach(() => { document.body.innerHTML = ''; setActivePinia(createPinia()); vi.stubGlobal('fetch', fetchMock); fetchMock.mockReset(); document.cookie = 'XSRF-TOKEN=abc; path=/'; });

function signIn(role: 'owner' | 'viewer' | 'maintainer'): void {
  const session = useSession();
  session.identity = { user: { id: ID, email: 'moi@example.test' }, organizations: [{ id: ORG, slug: 'a', name: 'A', role }] };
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
  const wrapper = mount(page, { props, global: { plugins: [Quasar, i18n, router] }, attachTo: document.body });
  await flushPromises();
  return wrapper;
}
const sent = (): { path: string; body: unknown; headers: Record<string, string> }[] => fetchMock.mock.calls.filter(([, o]) => o?.method !== 'GET').map(([u, o]) => ({ path: String(u), body: o?.body === undefined ? undefined : JSON.parse(String(o.body)), headers: o?.headers as Record<string, string> }));
const button = (w: VueWrapper, label: string) => w.findAll('button, a').find((b) => b.text() === label);
const inDialog = (label: string): HTMLElement => [...document.querySelectorAll<HTMLElement>('.q-dialog button')].find((b) => b.textContent?.trim() === label) ?? (() => { throw new Error(`bouton absent : ${label}`); })();

const CHECKS = ['scope', 'coherence', 'target', 'base', 'analysis', 'resolved', 'introduced', 'install_scripts', 'release_age'] as const;
const correction: Remediation = {
  id: ID, application_id: ID, action_id: ID, resource_id: ID, repository: 'equipe/portail', ecosystem: 'npm', package: 'lodash', from: ['4.17.20'], to: '4.17.21', major: false, status: 'verified', reason: null, reason_subject: null, revision: 2, review_url: null, created_at: T, updated_at: T, application_name: 'Portail',
  provenance: { vulnerabilities: [{ advisory: 'CVE-2021-23337', severity: 'high', title: '<img src=x>', finding_id: ID }], rules: ['severity_high'], severity: 'high', commit: 'b'.repeat(40), first_seen_at: T, knowledge_bundle_id: 'base-1', knowledge_updated_at: T },
  base_commit: 'b'.repeat(40), target_ref: 'refs/heads/main', verdict: 'verified', checks: [...CHECKS.map((code) => ({ code, state: 'passed' as const, details: [] })), { code: 'functional', state: 'not_performed', details: [] }],
  changes: { changed: [{ name: 'lodash', from: '4.17.20', to: '4.17.21' }], added: [], removed: [], install_scripts: [] }, files: ['package-lock.json'], vulnerabilities: { before: 1, after: 0, fixed: [{ id: 'CVE-2021-23337', severity: 'high', package: 'lodash', version: '4.17.20' }], remaining: [], introduced: [] },
  analysis: { state: 'complete', scanner_version: '0.77.0', knowledge_bundle_id: 'base-2', knowledge_updated_at: T }, context_digest: HASH, content_digest: HASH, patch_available: true, risks: [], policy_version: 0, regression_risk: 'not_evaluated', approval: null,
  publication: { possible: false, obstacles: ['publication_disabled', 'code_inconnu'], branch: null, commit: null, number: null, state: null, uncertain: false }, deployment: 'not_merged', history: [{ revision: 2, verdict: 'verified', base_commit: 'b'.repeat(40), created_at: T }], allowed_actions: ['approve', 'reject', 'revise', 'cancel', 'download'],
};
const approval = { decision: 'approved' as const, by: 'securite@example.test', role: 'security' as const, comment: null, at: T, expires_at: T, valid: true };
const show = (r: Partial<Remediation> = {}): Promise<VueWrapper> => { signIn('owner'); const body = { ...correction, ...r }; serve({ [`/remediations/${ID}`]: body, '/approve': body, '/publish': body }); return render(CorrectionDetail, { org: ORG, id: ID }); };

describe('correction', () => {
  it('explique le problème, le changement, les vérifications et la suite sans vocabulaire interne', async () => {
    const w = await show();
    const visible = w.text().replace(w.get('[data-testid=expert]').text(), '');
    for (const part of ['Corriger lodash', 'Passer de 4.17.20 à 4.17.21, dans equipe/portail', 'puis approuvez ou refusez', '1 faille connue', 'Élevée', 'Aucun autre paquet ne change', 'Votre code ne l\'est pas', '1 faille corrigée, 0 restante', 'La publication n\'est pas activée', 'code_inconnu']) expect(visible).toContain(part);
    expect(visible).not.toMatch(/CVE-|package-lock|refs\/heads|digest|context|publication_disabled|not_performed|[ab]{20}/);
    expect(w.find('img').exists()).toBe(false);
  });
  it.each(['preparing', 'verifying', 'verified', 'approved', 'publishing', 'published', 'merged', 'deployed', 'blocked', 'rejected', 'stale', 'closed', 'cancelled'] as const)('ne cache jamais le risque de régression : %s', async (status) => {
    const w = await show({ status, approval });
    expect(w.get('[data-testid=regression]').text()).toMatch(status === 'deployed' ? /non évalué.*n'a pas lancé votre application.*Vérifiez/ : /non évalué.*n'a pas lancé votre application.*Testez-la/);
    const functional = w.get('[data-check=functional]');
    expect(functional.text()).toContain('Non vérifié');
    expect(functional.find('.text-positive').exists()).toBe(false);
    expect(w.text()).not.toMatch(/sans risque|aucun risque|garanti/i);
    // Le vert est réservé à une version vue en production.
    expect(w.find('[data-tone=positive]').exists()).toBe(status === 'deployed');
    expect(w.get('[data-testid=next]').text()).not.toMatch(/correctionNext|correctionStatus/);
  });
  it('approuve exactement le contenu affiché, après confirmation', async () => {
    const w = await show();
    await button(w, 'Approuver')?.trigger('click');
    await flushPromises();
    expect(sent()).toEqual([]);
    expect(document.querySelector('.q-dialog')?.textContent).toContain('n\'a pas été testé');
    inDialog('Approuver').click();
    await vi.waitFor(() => expect(sent()).toHaveLength(1));
    expect(sent()[0]).toMatchObject({ path: expect.stringMatching(/\/approve$/), body: { expected_revision: 2, context_digest: HASH, decision: 'approved' } });
  });
  it('annonce ce que l\'envoi va faire et ce qu\'il ne fera pas', async () => {
    const w = await show({ status: 'approved', approval, allowed_actions: ['publish', 'download', 'cancel'], publication: { ...correction.publication, possible: true, obstacles: [] } });
    await button(w, 'Proposer dans le dépôt')?.trigger('click');
    await flushPromises();
    expect(document.querySelector('.q-dialog')?.textContent).toMatch(/equipe\/portail.*branche principale n'est pas modifiée.*une personne devra fusionner/);
    inDialog('Proposer dans le dépôt').click();
    await vi.waitFor(() => expect(sent()).toHaveLength(1));
    expect(sent()[0]?.headers['Idempotency-Key']).toBeTruthy();
    expect(sent()[0]?.body).toEqual({ expected_revision: 2, context_digest: HASH });
  });
  it('dit quand une preuve manque, quand l\'issue est incertaine et quand une autre personne doit décider', async () => {
    let w = await show({ status: 'blocked', verdict: 'unknown', reason: 'analysis_unknown', reason_subject: 'lodash@4.17.21', allowed_actions: ['revise'] });
    expect(w.get('[data-testid=next]').text()).toMatch(/base de failles est trop ancienne.*lodash@4\.17\.21.*une preuve manque/);
    expect(button(w, 'Télécharger le correctif')).toBeUndefined();
    w = await show({ status: 'publishing', publication: { ...correction.publication, uncertain: true } });
    expect(w.get('[data-testid=uncertain]').text()).toContain('relit le dépôt');
    w = await show({ allowed_actions: ['reject', 'download'], risks: ['major_change', 'exception_used'], major: true });
    expect(w.text()).toContain('Une autre personne doit approuver');
    expect(w.get('[data-testid=risks]').text()).toMatch(/majeure.*dérogation/);
    w = await show({ status: 'approved', approval: { ...approval, valid: false }, reason: 'code_nouveau' });
    expect(w.text()).toContain('Cette approbation ne vaut plus');
    expect(w.get('[data-testid=reason]').text()).toContain('code_nouveau');
  });
  it('distingue fusionnée et en ligne', async () => {
    const w = await show({ status: 'merged', deployment: 'unknown' });
    expect(w.get('[data-testid=deployment]').text()).toContain('Inconnue');
    expect(w.findAll('[data-step=Done]')).toHaveLength(4);
    expect(w.get('[data-step=Current]').text()).toContain('Mise en ligne');
  });
  it('donne les preuves complètes à l\'expert', async () => {
    const w = await show({ publication: { ...correction.publication, branch: 'appguardian/lodash-4-17-21-x-r2', commit: 'c'.repeat(40), number: 7 }, review_url: 'https://gitlab.example.test/equipe/portail/-/merge_requests/7' });
    await w.get('[data-testid=expert] [role=button]').trigger('click');
    for (const part of ['b'.repeat(40), HASH, 'refs/heads/main', 'package-lock.json', 'CVE-2021-23337', 'base-2', '0.77.0', 'appguardian/lodash-4-17-21-x-r2']) expect(w.get('[data-testid=expert]').text()).toContain(part);
    expect(button(w, 'Ouvrir la demande de modification')?.attributes()).toMatchObject({ rel: 'noopener noreferrer', href: 'https://gitlab.example.test/equipe/portail/-/merge_requests/7' });
  });
});

const action = { id: ID, kind: 'upgrade_package', horizon: 'now', priority: 90, severity: 'high', rules: ['severity_high'], target: { ecosystem: 'npm', name: 'lodash', label: 'lodash', from: ['4.17.20'], to: '4.17.21', complete: true, major: false }, places: [], vulnerabilities: 1, due_at: null, limits: [], eligibility: 'eligible', status: 'open', first_seen_at: T, completed_at: null, application_id: ID, application_name: 'Portail', problems: [], problems_truncated: false };
describe('depuis le plan de maintenance', () => {
  const open = (role: 'viewer' | 'maintainer', repositories: unknown[], over = {}): Promise<VueWrapper> => { signIn(role); serve({ [`/maintenance-actions/${ID}`]: { ...action, repositories, ...over } }); return render(ActionDetail, { org: ORG, id: ID }); };
  const repository = { resource_id: ID, name: 'equipe/portail', remediation: null };
  it('propose de préparer la correction, et seulement à qui le peut', async () => {
    expect(button(await open('viewer', [repository]), 'Préparer la correction')).toBeUndefined();
    expect(button(await open('maintainer', [{ ...repository, remediation: correction }]), 'Préparer la correction')).toBeUndefined();
    expect(button(await open('maintainer', [repository], { eligibility: 'no_fix_known' }), 'Préparer la correction')).toBeUndefined();
    expect(button(await open('maintainer', [{ ...repository, remediation: { ...correction, status: 'blocked' } }]), 'Préparer la correction')).toBeDefined();
    const w = await open('maintainer', [repository]);
    expect(w.text()).toContain('sans toucher à votre dépôt');
    fetchMock.mockImplementation(async (_, o) => new Response(JSON.stringify(o?.method === 'POST' ? { code: 'RESOLVER_MISSING' } : { data: action }), { status: o?.method === 'POST' ? 409 : 200 }));
    await button(w, 'Préparer la correction')?.trigger('click');
    await vi.waitFor(() => expect(w.get('[role=alert]').text()).toContain('Aucun agent ne sait préparer'));
  });
});

describe('réglages', () => {
  const setting = { resource_id: ID, repository: 'equipe/portail', mode: 'download', opening_effect: 'unknown', pool_id: null, unprotected_target_accepted_at: null, unprotected_target_accepted_by: null, publishers_ready: 0 };
  const pool = { id: ID, name: 'publication', zone_id: ID, allowed_job_types: ['change.publish'], max_concurrency: 1, enabled: true, created_at: T };
  it('n\'active pas l\'envoi tant que son effet est inconnu', async () => {
    signIn('owner');
    serve({ '/remediations': [], '/resources': [{ id: ID }], '/pools': [pool], '/publication': setting, [`/applications/${ID}`]: { id: ID, name: 'Portail' } });
    const w = await render(ApplicationCorrections, { org: ORG, id: ID });
    expect(w.get('[data-testid=publication]').text()).toContain('Téléchargement seulement');
    await button(w, 'Modifier')?.trigger('click');
    await flushPromises();
    const choose = async (text: string): Promise<void> => { ([...document.querySelectorAll<HTMLElement>('.q-dialog [role=radio]')].find((x) => x.textContent?.includes(text)) ?? document.body).click(); await flushPromises(); };
    await choose('Ouvrir une demande');
    expect(inDialog('Enregistrer').hasAttribute('disabled')).toBe(true);
    await choose('Aucun déploiement');
    expect(inDialog('Enregistrer').hasAttribute('disabled')).toBe(false);
    inDialog('Enregistrer').click();
    await vi.waitFor(() => expect(sent()).toHaveLength(1));
    expect(sent()[0]?.body).toEqual({ mode: 'draft', opening_effect: 'none', accept_unprotected_target: false, pool_id: ID });
  });
  const rules = { allow_major: true, max_introduced_severity: 'none', allow_install_scripts: false, second_person: 'risky', approval_hours: 72 };
  const exception = { id: ID, rule: 'recent_version', ecosystem: 'npm', package: 'lodash', version: '4.17.21', reason: 'urgence', status: 'requested', requested_by: 'moi@example.test', decided_by: null, decided_at: null, expires_at: T, created_at: T };
  const settings = (role: 'owner' | 'viewer' | 'maintainer', control: object, e: object = exception): Promise<VueWrapper> => {
    signIn(role);
    serve({ '/remediation-control': { stopped: false, scope: null, reason: null, changed_by: null, changed_at: null, ...control }, '/remediation-policy': { version: 0, rules, created_at: null, author: null }, '/policy-exceptions': [e] });
    return render(CorrectionRules, { org: ORG });
  };
  it('laisse arrêter en urgence, mais pas approuver sa propre dérogation', async () => {
    let w = await settings('owner', {});
    expect(button(w, 'Accorder')).toBeUndefined();
    expect(button(w, 'Refuser')).toBeDefined();
    w = await settings('owner', {}, { ...exception, requested_by: 'autre@example.test' });
    expect(button(w, 'Accorder')).toBeDefined();
    await button(w, 'Tout arrêter')?.trigger('click');
    await flushPromises();
    expect(document.querySelector('.q-dialog')?.textContent).toContain('Les analyses continuent');
    w = await settings('maintainer', { stopped: true, scope: 'organization', reason: 'incident', changed_by: 'x', changed_at: T });
    expect(w.get('[data-testid=control]').text()).toContain('incident');
    expect(button(w, 'Reprendre')).toBeUndefined();
    w = await settings('owner', { stopped: true, scope: 'installation', reason: 'incident', changed_at: T });
    expect(button(w, 'Reprendre')).toBeUndefined();
    w = await settings('viewer', {});
    for (const label of ['Tout arrêter', 'Modifier les règles', 'Demander une dérogation', 'Refuser']) expect(button(w, label)).toBeUndefined();
  });
});

it('chaque état a un libellé et une suite', () => {
  expect(Object.keys(corrections.next).filter((k) => k !== 'approvedDownload').sort()).toEqual(Object.keys(corrections.status).sort());
});
