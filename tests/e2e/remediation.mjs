// Démonstration de M2 : corrections npm et Composer, de la préparation à la mise en ligne constatée. Lancer par scripts/demo-scan.sh remediation.
// Réels en plus du banc (lab.mjs) : npm et Composer sous gVisor, relais, documents des registres servis par un miroir interne, publicateur séparé.
// L'hôte Git est l'API simulée (gitlab.mjs), ou un vrai GitLab si GUARDIAN_DEMO_GITLAB est fourni. Simulée : la mise en production, annoncée par une personne.
import { execFile, spawn, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { a11y } from './a11y.mjs';
import { agentLogs, artisan, boot, call, compose, configure, configurePublisher, demo, enroll, exec, gitHost, gitPort, gitToken, gitlab, launcherOutput, ok, open, origin, password, problems, project, root, run, shot, sql, start, until, work, writeToken } from './lab.mjs';
import { startMirror } from './mirror.mjs';

const fixture = (f) => readFileSync(`${root}/tests/fixtures/correction-npm-composer/${f}`, 'utf8');
const files = Object.fromEntries(['front/package.json', 'front/package-lock.json', 'api/composer.json', 'api/composer.lock'].map((f) => [f, fixture(f)]));
const services = [];
let serviceLog = '';
run(async () => {
  try { await demonstration(); } catch (e) { console.error(serviceLog.slice(-3000)); throw e; } finally { services.reverse().forEach((f) => f()); }
});

/** Relais (compte sans droit) et résolveur (gVisor), comme les deux services de l'hôte. */
async function startResolver(mirror) {
  mkdirSync(`${demo}/relay`, { mode: 0o700 });
  mkdirSync(`${demo}/resolver`, { mode: 0o755 });
  copyFileSync(mirror.ca, `${demo}/miroir-ca.pem`);
  exec('chown', ['1:1', `${demo}/relay`]);
  const upstream = (eco, canonical) => `${eco}: {url: ${mirror.url}/${eco}/, canonical_url: ${canonical}, ca_file: ${demo}/miroir-ca.pem}\n`;
  writeFileSync(`${demo}/relay.yaml`, `socket: ${demo}/relay/relay.sock\nexception_socket: ${demo}/relay/exception.sock\nmin_age: 168h\n${upstream('npm', 'https://registry.npmjs.org/')}${upstream('composer', 'https://packagist.org/downloads/')}`, { mode: 0o644 });
  writeFileSync(`${demo}/resolver.yaml`, `socket: ${demo}/resolver/resolve.sock\nagent_uid: 10001\nrunsc: ${process.env.GUARDIAN_DEMO_RUNSC}\nruntimes_dir: ${demo}/runtimes\nrelay_socket: ${demo}/relay/relay.sock\nrelay_exception_socket: ${demo}/relay/exception.sock\nstate_dir: ${demo}/resolver-state\n`, { mode: 0o600 });
  const serve = async (label, command, args, socket, options = {}) => {
    const p = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH }, ...options });
    for (const s of [p.stdout, p.stderr]) s.on('data', (d) => { serviceLog += d; });
    services.push(() => p.kill('SIGTERM'));
    await until(`${label} prêt`, async () => { if (p.exitCode !== null) throw new Error(`${label} arrêté : ${serviceLog}`); return spawnSync('test', ['-S', socket]).status === 0; }, 90);
  };
  await serve('relais', `${demo}/guardian-relay`, ['--config', `${demo}/relay.yaml`], `${demo}/relay/relay.sock`, { uid: 1, gid: 1 });
  await serve('résolveur', `${demo}/guardian-sandbox`, ['resolve-serve', '--config', `${demo}/resolver.yaml`], `${demo}/resolver/resolve.sock`);
}

async function demonstration() {
  const mirror = await startMirror({ work: `${demo}/mirror-tls`, files: `${demo}/mirror`, port: 18450 });
  services.push(mirror.close);
  const { a, b, commits: [v1] } = await boot([['42', 'equipe/boutique', files]]);
  await startResolver(mirror);
  const base = `/orgs/${a.org}`;
  const ui = await open('owner@alpha.example');
  const security = await open('security@alpha.example');
  const viewer = await open('viewer@alpha.example');
  const beta = await open('owner@beta.example');
  const get = async (path, page = ui) => (await call(page, 'GET', path)).body.data;
  const post = (path, body, page = ui) => call(page, 'POST', `${base}${path}`, body);
  const box = ui.getByRole('dialog');
  const click = async (name, page = ui) => page.getByRole('button', { name, exact: true }).click();
  const host = () => gitlab.inspect('42');
  const view = (id) => `${origin}/o/${a.org}/corrections/${id}`;
  const read = (id) => get(`${base}/remediations/${id}`);
  const reach = (id, states, seconds = 200) => until(`correction ${states}`, async () => { const r = await read(id); return [states].flat().includes(r.status) && r; }, seconds);
  console.log(`hôte Git : ${gitlab.name} ; paquets : miroir interne (documents réels)`);

  // --- 0. Sortie vers Internet bloquée et comptée
  const subnet = exec('docker', ['network', 'inspect', `${project}_edge`, '-f', '{{(index .IPAM.Config 0).Subnet}}']).stdout.trim();
  const rule = ['-s', subnet, '!', '-d', '172.16.0.0/12', '-j', 'DROP'];
  const blocked = () => Number(exec('iptables', ['-L', 'DOCKER-USER', '-n', '-v', '-x']).stdout.split('\n').find((l) => l.includes(subnet)).trim().split(/\s+/)[0]);
  exec('iptables', ['-I', 'DOCKER-USER', ...rule]);
  services.push(() => exec('iptables', ['-D', 'DOCKER-USER', ...rule], { check: false }));
  compose(['exec', '-T', 'web', 'wget', '-T', '2', '-q', '-O', '-', 'http://1.1.1.1/'], { check: false });
  const witness = blocked();
  ok(witness > 0, 'témoin : une sortie vers Internet est bloquée et comptée');

  // --- 1. Rattacher le dépôt. Un agent sans résolveur ne promet rien
  const app = (await get(`${base}/applications`))[0].id;
  const connection = (await post('/connections', { name: 'gitlab-int', pool_id: a.pool, type: 'gitlab', base_url: `https://${gitHost}:${gitPort}` })).body.data.id;
  await ui.goto(`${origin}/o/${a.org}/connections`);
  const snippet = await ui.getByTestId('agent-config').textContent();
  const fixes = ['connection.verify', 'repository.scan', 'sbom.rescan', 'remediation.resolve', 'remediation.verify', 'change.observe'];
  configure('alpha-1', snippet, gitlab.path('42'), '', { types: fixes, tail: 'resolver: {socket: /run/guardian-resolver/resolve.sock}\n' });
  enroll('alpha-1', (await post(`/pools/${a.pool}/enrollment-tokens`, {})).body.data.token);
  start('alpha-1');
  await until('agent prêt', async () => (await get(`${base}/connections/${connection}`)).agents_ready === 1);
  await post(`/connections/${connection}/verify`, {});
  await until('connexion vérifiée', async () => (await get(`${base}/connections/${connection}`)).status === 'verified');
  const attached = await post(`/applications/${app}/resources`, { connection_id: connection, project_key: gitlab.key('42'), role: 'backend' });
  const resource = attached.body.data.id;
  const scan = (commit) => until(`commit ${commit.slice(0, 8)} analysé`, async () => {
    const plan = await get(`${base}/applications/${app}/maintenance`);
    return plan.sources[0]?.commit === commit && plan;
  }, 200);
  await post(`/applications/${app}/scans`, { resource_id: resource });
  await scan(v1);
  const plan = await until('plan complet', async () => { const p = await get(`${base}/applications/${app}/maintenance`); return ['lodash', 'minimist', 'twig/twig'].every((n) => p.actions.some((x) => x.target?.name === n)) && p; });
  const action = (name) => plan.actions.find((x) => x.target?.name === name);
  ok(['lodash', 'minimist', 'twig/twig'].every((n) => action(n).eligibility === 'eligible'), `dépôt réel analysé : ${plan.actions.length} actions, dont npm et Composer`);
  const prepare = (name, page = ui) => post(`/maintenance-actions/${action(name).id}/remediations`, { resource_id: resource }, page);
  ok((await prepare('lodash')).body.code === 'CORRECTIONS_NOT_ALLOWED', 'corrections refusées tant que le pool ne les autorise pas');
  await ui.goto(`${origin}/o/${a.org}/agents`);
  await click('Autoriser les corrections');
  await ui.getByRole('button', { name: 'Autoriser les corrections' }).waitFor({ state: 'detached' });

  // --- 2. Préparer : trois cas en même temps
  const twig = action('twig/twig').target.to.replace(/^v/, '');
  const lodash = action('lodash').target.to;
  mirror.absent.add(`composer:twig/twig@${twig}`);
  ok((await prepare('lodash', viewer)).status === 403, 'une personne en lecture seule ne prépare rien');
  await ui.goto(`${origin}/o/${a.org}/actions/${action('lodash').id}`);
  await click('Préparer la correction');
  await ui.getByTestId('regression').waitFor();
  const first = ui.url().split('/').at(-1);
  await shot(ui, '01-preparation');
  const parent = (await prepare('minimist')).body.data.id;
  const second = (await prepare('twig/twig')).body.data.id;
  ok((await prepare('lodash')).body.code === 'REMEDIATION_ACTIVE', 'une seule correction à la fois par paquet et par dépôt');
  let ready = await reach(first, ['verified', 'blocked']);
  if (ready.reason === 'introduced_failed') { // constaté avec la vraie base : lodash 4.18.0 corrige les failles visées et en apporte une autre
    const [fault] = ready.vulnerabilities?.introduced ?? [];
    ok(ready.verdict === 'refused' && !ready.patch_available, `npm : lodash ${ready.to} refusée, elle apporte une autre faille connue (${fault?.id})`);
    await ui.goto(view(first));
    await ui.getByTestId('reason').waitFor();
    await shot(ui, '01b-version-refusee');
    await click('Refaire la correction');
    ready = await until('nouvelle cible', async () => { const r = await read(first); return r.revision === 2 && ['verified', 'blocked'].includes(r.status) && r; }, 200);
    ok(ready.to !== lodash, `cible relevée toute seule : ${ready.to}`);
  }
  ok(ready.status === 'verified', `npm : lodash ${ready.from} vers ${ready.to} préparée puis vérifiée (${ready.reason ?? 'aucun obstacle'})`);
  ok(ready.files.join() === 'front/package-lock.json' || ready.files.join() === 'front/package-lock.json,front/package.json' || ready.files.join() === 'front/package.json,front/package-lock.json', `seuls les fichiers de dépendances changent : ${ready.files.join(', ')}`);
  ok(ready.changes.changed.length === 1 && ready.changes.added.length + ready.changes.removed.length === 0, 'un seul paquet change');
  ok(ready.checks.find((c) => c.code === 'functional').state === 'not_performed' && ready.regression_risk === 'not_evaluated', 'le fonctionnement est annoncé non vérifié');
  ok(ready.provenance.commit === v1 && ready.provenance.vulnerabilities.length > 0 && ready.vulnerabilities.fixed.length >= ready.provenance.vulnerabilities.length && ready.vulnerabilities.introduced.length === 0, `version candidate réanalysée : ${ready.vulnerabilities.fixed.length} faille(s) corrigée(s), aucune apportée`);
  const stuck = await reach(parent, 'blocked');
  ok(stuck.reason === 'blocked_by_parent' && stuck.reason_subject.includes('mkdirp'), `npm : minimist imposé par un autre paquet, correction bloquée et expliquée (${stuck.reason_subject})`);
  await ui.goto(view(parent));
  await ui.getByTestId('reason').waitFor();
  await shot(ui, '02-bloquee-par-un-parent');
  let t = await reach(second, 'blocked');
  ok(t.reason === 'version_absent', `Composer : twig ${twig} absent du miroir interne : bloqué, sans chercher ailleurs (${t.reason} ${t.reason_subject})`);

  // --- 3. Une version trop récente, et sa dérogation
  mirror.absent.clear();
  mirror.recent.add(`composer:twig/twig@${twig}`);
  await post(`/remediations/${second}/revisions`);
  t = await reach(second, 'blocked');
  ok(t.reason === 'version_too_recent', 'version publiée aujourd\'hui : bloquée par prudence');
  await ui.goto(`${origin}/o/${a.org}/corrections`);
  await click('Demander une dérogation');
  await box.getByLabel('Registre').click();
  await ui.getByRole('option', { name: 'composer' }).click();
  await box.getByLabel('Paquet').fill('twig/twig');
  await box.getByLabel('Version exacte').fill(twig);
  await box.getByLabel('Motif').fill('SYNTHETIC : faille exploitée, attente impossible');
  await click('Demander une dérogation', box);
  await ui.getByTestId('exceptions').getByText('En attente').waitFor();
  const exception = (await get(`${base}/policy-exceptions`))[0];
  ok(await ui.getByRole('button', { name: 'Accorder' }).count() === 0 && (await post(`/policy-exceptions/${exception.id}/decide`, { decision: 'approved' })).status >= 400, 'dérogation : la personne qui la demande ne peut pas se l\'accorder');
  await security.goto(`${origin}/o/${a.org}/corrections`);
  await click('Accorder', security);
  await security.getByTestId('exceptions').getByText('Accordée').waitFor();
  await shot(security, '03-regles-et-derogation');
  ok((await a11y(security)).length === 0, 'page des règles : titres, boutons et tableaux nommés');
  await post(`/remediations/${second}/revisions`);
  t = await reach(second, ['verified', 'blocked']);
  ok(t.status === 'verified' && t.risks.includes('exception_used') && t.checks.some((c) => c.state === 'waived'), `Composer : twig ${t.from} vers ${t.to} vérifiée avec la dérogation, affichée comme telle (${t.reason ?? 'aucun obstacle'})`);
  ok(t.files.every((f) => /^api\/composer\.(json|lock)$/.test(f)), `seuls les fichiers Composer changent : ${t.files.join(', ')}`);

  // --- 4. Décider. Sans publicateur, le correctif se télécharge
  await ui.goto(view(first));
  await ui.getByTestId('checks').waitFor();
  const shown = await ui.locator('main').innerText();
  ok(!/CVE-\d|refs\/heads|package-lock/.test(shown) && shown.includes('Risque de régression : non évalué') && shown.includes('Testez-la'), 'écran sans vocabulaire technique ; risque de régression annoncé non évalué');
  ok((await a11y(ui)).length === 0, 'écran de correction : titres, boutons et liens nommés');
  await shot(ui, '04-correction-verifiee');
  ok((await post(`/remediations/${first}/publish`, { expected_revision: ready.revision, context_digest: ready.context_digest })).status === 409, 'publier sans approbation : refusé par le serveur');
  ok((await post(`/remediations/${first}/approve`, { expected_revision: ready.revision, context_digest: 'f'.repeat(64), decision: 'approved' })).body.code === 'CORRECTION_CHANGED', 'approuver un autre contenu que celui affiché : refusé');
  ok((await post(`/remediations/${first}/approve`, { expected_revision: ready.revision, context_digest: ready.context_digest, decision: 'approved' }, viewer)).status === 403, 'approuver sans en avoir le droit : refusé');
  const patch = await ui.evaluate(async (u) => (await fetch(u)).text(), `/api/v1${base}/remediations/${first}/patch`);
  const clone = mkdtempSync(`${work}/depot-`);
  for (const [f, content] of Object.entries(files)) { mkdirSync(`${clone}/${f.split('/')[0]}`, { recursive: true }); writeFileSync(`${clone}/${f}`, content); }
  exec('git', ['-C', clone, 'init', '-q']);
  exec('git', ['-C', clone, 'apply'], { input: patch });
  ok(JSON.parse(readFileSync(`${clone}/front/package-lock.json`, 'utf8')).packages['node_modules/lodash'].version === ready.to, 'correctif téléchargé et appliqué par git sur une copie du dépôt');
  ok(Object.keys((await host()).refs).join() === 'refs/heads/main', 'rien n\'a encore été écrit chez l\'hôte Git');

  // --- 5. Publicateur séparé : sa configuration locale prime sur le serveur
  const zone = (await get(`${base}/pools`)).find((p) => p.id === a.pool).zone_id;
  const pool = (await post('/pools', { name: 'publication', zone_id: zone, allowed_job_types: ['change.publish'], max_concurrency: 1 })).body.data;
  ok((await call(ui, 'PATCH', `${base}/pools/${pool.id}`, { allowed_job_types: ['change.publish', 'repository.scan'] })).status === 422, 'un pool ne peut pas mêler écriture et analyse');
  configurePublisher('pub-1', { connection: 'gitlab-int', id: connection, targets: 'equipe/un-autre-depot' });
  enroll('pub-1', (await post(`/pools/${pool.id}/enrollment-tokens`, {})).body.data.token);
  start('pub-1');
  const setting = () => get(`${base}/resources/${resource}/publication`);
  await ui.goto(`${origin}/o/${a.org}/applications/${app}/corrections`);
  await ui.getByTestId('publication').getByRole('button', { name: 'Modifier' }).click();
  await box.getByRole('radio', { name: /Ouvrir une demande/ }).click();
  ok(await box.getByRole('button', { name: 'Enregistrer' }).isDisabled(), 'effet de l\'ouverture inconnu : la publication ne peut pas être activée');
  await box.getByRole('radio', { name: 'Aucun déploiement' }).click();
  await shot(ui, '05-reglage-de-publication');
  await click('Enregistrer', box);
  await box.waitFor({ state: 'hidden' });
  await until('publicateur en ligne', async () => (await setting()).publishers_ready === 1);
  await ui.goto(view(first));
  await click('Approuver');
  await click('Approuver', box);
  await reach(first, 'approved');
  await ui.reload();
  await shot(ui, '06-approuvee');
  const publish = async (id, page = ui) => { const r = await read(id); return post(`/remediations/${id}/publish`, { expected_revision: r.revision, context_digest: r.context_digest }, page); };
  ok((await publish(first)).status < 300, 'publication demandée');
  const denied = await until('refus local', async () => { const r = await read(first); return r.status !== 'publishing' && r; }, 200);
  ok(denied.reason === 'target_forbidden' && Object.keys((await host()).refs).length === 1, `dépôt absent de la liste locale du publicateur : il refuse l'ordre du serveur, rien n'est écrit (état ${denied.status})`);

  // --- 6. Publication réelle
  exec('docker', ['rm', '-f', `${project}-pub-1`]);
  configurePublisher('pub-1', { connection: 'gitlab-int', id: connection, targets: gitlab.path('42') });
  start('pub-1');
  await until('publicateur de retour', async () => (await read(first)).publication.possible, 120);
  await ui.goto(view(first));
  await click('Proposer dans le dépôt');
  await click('Proposer dans le dépôt', box);
  const proposed = await reach(first, 'published');
  const seen = await host();
  const [request] = seen.requests;
  ok(seen.requests.length === 1 && request.draft === true && request.state === 'opened' && request.target_branch === 'main' && request.sha === proposed.publication.commit, `demande de modification en brouillon ouverte chez l'hôte : n° ${request.iid}`);
  ok(seen.refs['refs/heads/main'] === v1 && Object.keys(seen.refs).length === 2, `branche principale intacte ; une seule branche créée (${JSON.stringify(seen.refs)})`);
  ok((await gitlab.changed('42', v1, request.sha)).sort().join() === [...ready.files].sort().join(), 'le contenu publié est exactement celui qui a été approuvé');
  ok(/Non vérifié.*régression n'est pas évalué/s.test(request.description), 'la demande dit elle-même que le fonctionnement n\'est pas testé');
  // Un vrai commit au-dessus de main, en poussée normale puis forcée : le refus doit venir de l'hôte, pas d'une panne.
  const remote = `https://oauth2:${writeToken}@${gitHost}:${gitPort}/${gitlab.path('42')}.git`;
  const git = (...args) => new Promise((done) => { // jamais spawnSync : l'hôte simulé tourne dans ce processus
    execFile('git', ['-C', clone, '-c', `http.sslCAInfo=${gitlab.ca}`, '-c', `http.curloptResolve=${gitHost}:${gitPort}:${hostAddress()}`, '-c', 'user.name=SYNTHETIC', '-c', 'user.email=synthetic@example.invalid', ...args], { encoding: 'utf8', timeout: 60_000, env: { PATH: process.env.PATH, HOME: '/nonexistent', GIT_TERMINAL_PROMPT: '0', no_proxy: '*' } }, (error, out, err) => done({ failed: error !== null, out: out.trim(), err: err.replaceAll(writeToken, '***') }));
  });
  const fetched = await git('fetch', '-q', remote, 'refs/heads/main');
  ok(!fetched.failed, `le jeton du publicateur lit bien le dépôt ${fetched.err}`);
  const commit = (await git('commit-tree', 'FETCH_HEAD^{tree}', '-p', 'FETCH_HEAD', '-m', 'SYNTHETIC')).out;
  const pushes = [await git('push', remote, `${commit}:refs/heads/main`), await git('push', remote, `+${commit}:refs/heads/main`)];
  ok(/^[0-9a-f]{40}$/.test(commit) && pushes.every((r) => r.failed && /pre-receive hook declined/.test(r.err)) && (await host()).refs['refs/heads/main'] === v1, `même avec le jeton du publicateur, l'hôte refuse d'écrire sur la branche principale protégée ${pushes.every((r) => /pre-receive hook declined/.test(r.err)) ? '' : pushes.map((r) => r.err).join(' | ')}`);
  await ui.reload();
  await ui.getByTestId('next').getByText('Proposée dans le dépôt').or(ui.getByText('Proposée dans le dépôt')).first().waitFor();
  await ui.getByTestId('expert').getByRole('button').click();
  await shot(ui, '07-proposee-et-preuves');

  // --- 7. Seconde personne, puis arrêt d'urgence pendant une publication
  const decide = async (id, page) => { const r = await read(id); return post(`/remediations/${id}/approve`, { expected_revision: r.revision, context_digest: r.context_digest, decision: 'approved' }, page); };
  ok((await decide(second, ui)).body.code === 'SECOND_PERSON_REQUIRED', 'correction avec dérogation : la personne qui l\'a demandée ne peut pas l\'approuver');
  ok((await decide(second, security)).status < 300, 'une seconde personne l\'approuve');
  exec('docker', ['pause', `${project}-pub-1`]);
  ok((await publish(second)).status < 300, 'publication demandée, publicateur ralenti');
  await ui.goto(`${origin}/o/${a.org}/corrections`);
  await click('Tout arrêter');
  await box.getByLabel('Motif').fill('SYNTHETIC : incident');
  await click('Tout arrêter', box);
  await ui.getByTestId('control').getByText('Corrections arrêtées par').waitFor();
  await shot(ui, '08-arret-d-urgence');
  exec('docker', ['unpause', `${project}-pub-1`]);
  ok((await prepare('minimist')).body.code === 'REMEDIATION_STOPPED', 'pendant l\'arrêt : aucune nouvelle correction');
  const halted = await until('issue relue chez l\'hôte', async () => { const r = await read(second); return r.status !== 'publishing' && r; }, 200);
  ok(Object.keys((await host()).refs).length === 2 && (await host()).requests.length === 1, `arrêt pendant une publication : rien n'a été écrit, constaté chez l'hôte (état ${halted.status}, motif ${halted.reason})`);
  ok(sql("SELECT count(*) FROM jobs WHERE type = 'repository.scan' AND status IN ('failed', 'cancelled')") === '0', 'l\'analyse n\'est pas touchée par l\'arrêt');
  await ui.goto(`${origin}/o/${a.org}/corrections`);
  await click('Reprendre');
  await box.getByLabel('Motif').fill('SYNTHETIC : incident clos');
  await click('Reprendre', box);
  await ui.getByTestId('control').getByText('Les corrections sont permises').waitFor();
  artisan('guardian:remediations', 'stop', '--reason=SYNTHETIC installation');
  ok((await prepare('minimist')).body.code === 'REMEDIATION_STOPPED' && (await call(ui, 'POST', `${base}/remediation-control/resume`, { reason: 'SYNTHETIC essai' })) && (await get(`${base}/remediation-control`)).stopped, 'arrêt de toute l\'installation : une organisation ne peut pas le lever');
  artisan('guardian:remediations', 'resume');

  // --- 8. Une personne fusionne : « fusionnée » n'est pas « en ligne »
  const v2 = await gitlab.merge('42', request.iid);
  const merged = await reach(first, 'merged');
  ok(merged.deployment !== 'declared', `fusion par une personne, relue chez l'hôte ; pas encore en ligne (${merged.deployment})`);
  await ui.goto(view(first));
  await ui.getByTestId('deployment').waitFor();
  await shot(ui, '09-fusionnee-pas-en-ligne');
  await scan(v2);
  const stale = await reach(second, 'stale');
  ok(stale.reason === 'base_changed' && (await publish(second)).status === 409, 'le code a changé : l\'autre correction est dépassée et ne peut plus être publiée');
  await post(`/remediations/${second}/revisions`);
  t = await reach(second, ['verified', 'blocked']);
  ok(t.status === 'verified' && t.base_commit === v2 && t.approval === null, 'refaite sur le nouveau code : l\'ancienne approbation ne vaut plus');
  await decide(second, security);
  ok((await publish(second)).status < 300, 'seconde publication demandée');
  await reach(second, 'published');
  const both = await host();
  const composer = both.requests.find((r) => r.iid !== request.iid);
  ok(both.requests.length === 2 && composer.draft && both.refs['refs/heads/main'] === v2, `Composer : demande n° ${composer.iid} ouverte en brouillon, branche principale intacte`);
  ok((await gitlab.changed('42', v2, composer.sha)).every((f) => f.startsWith('api/composer.')), 'elle ne touche que Composer');

  // --- 9. « En ligne » seulement sur preuve
  const environment = (await post(`/applications/${app}/environments`, { slug: 'production', kind: 'prod', zone_id: zone })).body.data;
  const declared = await post(`/applications/${app}/deployments`, { environment_id: environment.id, resources: [{ component: 'boutique', commit: v2 }] });
  ok(declared.status === 201, `mise en production déclarée ${declared.status === 201 ? '' : JSON.stringify(declared.body)}`);
  const online = await reach(first, 'deployed');
  ok(online.deployment === 'declared' && (await read(second)).status === 'published', 'version corrigée déclarée en production ; l\'autre correction reste seulement proposée');
  await ui.goto(view(first));
  await ui.getByText('Terminé. La version corrigée').waitFor();
  await shot(ui, '10-en-ligne');
  await ui.goto(`${origin}/o/${a.org}/applications/${app}/corrections`);
  await ui.getByTestId('corrections').waitFor();
  await shot(ui, '11-liste-des-corrections');

  // --- 10. Isolation, secrets, hors ligne
  const foreign = [`/orgs/${b.org}/remediations/${first}`, `${base}/remediations/${first}`, `/orgs/${b.org}/remediations/${first}/patch`, `/orgs/${b.org}/resources/${resource}/publication`, `/orgs/${b.org}/applications/${app}/remediations`];
  const answers = await Promise.all(foreign.map((p) => call(beta, 'GET', p)));
  ok(answers.every((r) => r.status === 404 || r.body?.data?.length === 0), 'corrections, correctif et réglages de A : invisibles pour B');
  const audit = sql("SELECT string_agg(DISTINCT action, ' ') FROM audit_logs");
  ok(['approved', 'published', 'stopped', 'deployed'].every((w) => audit.includes(w)), 'préparation, décisions, publication et arrêt sont au journal d\'audit');
  const dump = compose(['exec', '-T', 'db', 'pg_dump', '-U', 'guardian_bootstrap', 'guardian']).stdout;
  const logs = compose(['logs', '--no-color']).out + agentLogs() + launcherOutput() + serviceLog;
  for (const [label, needle] of [['jeton de lecture', gitToken], ['jeton d\'écriture', writeToken], ['mot de passe', password]]) ok(!dump.includes(needle) && !logs.includes(needle), `« ${label} » absent de la base et des journaux`);
  ok(!exec('docker', ['inspect', `${project}-alpha-1`]).out.includes('pub-1') && readFileSync(`${work}/alpha-1/gitlab_read_token`, 'utf8').trim() !== readFileSync(`${work}/pub-1/gitlab_read_token`, 'utf8').trim(), 'l\'agent d\'analyse n\'a jamais le jeton d\'écriture');
  ok(blocked() === witness, 'hors ligne : ni l\'agent, ni le publicateur, ni le serveur n\'ont tenté de joindre Internet');
  ok(problems.length === 0, `aucune violation CSP, erreur JavaScript ni requête externe ${problems.join(' | ')}`);
  console.log(`miroir : ${mirror.state.served} documents servis ; demandes hors miroir refusées : ${[...new Set(mirror.refused)].join(', ') || 'aucune'}`);
}

const hostAddress = () => (gitlab.seen ? exec('docker', ['network', 'inspect', 'bridge', '-f', '{{(index .IPAM.Config 0).Gateway}}']).stdout : '127.0.0.1');
