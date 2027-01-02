// Démonstration de M1 : plan de maintenance, versions en ligne, SBOM de CI, veille sans activité Git. Lancer par scripts/demo-scan.sh maintenance.
// Réels en plus du banc (lab.mjs) : image construite et poussée dans un registre, Syft, curl, bundles signés, base Trivy, dates d'endoflife.date.
// Simulés : l'API GitLab, la « parution » des failles de lodash (retirées du premier bundle), la mise en production (annoncée, jamais observée).
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { a11y } from './a11y.mjs';
import { agentLogs, all, boot, call, canary, compose, configure, demo, enroll, exec, gitHost, gitPort, gitToken, gitlab, launcherOutput, ok, open, origin, password, problems, project, relay, run, shot, sleep, sql, start, until, work } from './lab.mjs';

const lock = (version) => JSON.stringify({ name: 'boutique', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'boutique', version: '1.0.0', dependencies: { lodash: version } }, 'node_modules/lodash': { version, resolved: `https://registry.npmjs.org/lodash/-/lodash-${version}.tgz` } } });
const files = (version) => ({ 'package.json': JSON.stringify({ name: 'boutique', version: '1.0.0', dependencies: { lodash: version }, engines: { node: '>=20' } }), 'package-lock.json': lock(version), '.nvmrc': '20.20.2\n', Dockerfile: 'FROM node:20-alpine\nCOPY . /app\n' });
const registry = '127.0.0.1:15005';

const cleanups = [];
run(async () => {
  try { await demonstration(); } finally { cleanups.forEach((f) => f()); }
});

async function demonstration() {
  const { a, b, commits: [v1] } = await boot([['42', 'equipe/boutique', { ...files('4.17.15'), 'src/config.js': `// SYNTHETIC\nexport const token = "${canary}";\n` }]], 'installee', { mail: true });
  const base = `/orgs/${a.org}`;
  const ui = await open('owner@alpha.example');
  const beta = await open('owner@beta.example');
  const get = async (path, page = ui) => (await call(page, 'GET', path)).body.data;
  const app = (await get(`${base}/applications`))[0].id;
  const page = `${origin}/o/${a.org}/applications/${app}`;
  const plan = () => get(`${base}/applications/${app}/maintenance`);
  const settled = (label, test, seconds = 150) => until(label, async () => { const p = await plan(); return test(p) && p; }, seconds);
  const production = (p) => p.environments.find((e) => e.slug === 'production');
  const box = ui.getByRole('dialog');
  const install = (n, config = `${demo}/sandbox.yaml`) => exec(`${demo}/guardian-sandbox`, ['install-bundle', '--config', config, '--keys', `${demo}/bundles/keys.json`, '--archive', `${demo}/bundles/${n}.tar`], { check: false });
  const catalogue = (n, service = 'migrate') => compose(['run', '--rm', '-T', '-v', `${demo}/bundles/${n}.tar:/bundle.tar:ro`, '-v', `${demo}/bundles/keys.json:/keys.json:ro`, service, 'php', 'artisan', 'guardian:bundle:import', '/bundle.tar', '--keys=/keys.json'], { check: false });

  // --- 0. Toute sortie vers Internet est bloquée et comptée, avec un témoin : le compteur voit bien une tentative
  const subnet = exec('docker', ['network', 'inspect', `${project}_edge`, '-f', '{{(index .IPAM.Config 0).Subnet}}']).stdout.trim();
  const rule = ['-s', subnet, '!', '-d', '172.16.0.0/12', '-j', 'DROP'];
  const blocked = () => Number(exec('iptables', ['-L', 'DOCKER-USER', '-n', '-v', '-x']).stdout.split('\n').find((l) => l.includes(subnet)).trim().split(/\s+/)[0]);
  exec('iptables', ['-I', 'DOCKER-USER', ...rule]);
  cleanups.push(() => exec('iptables', ['-D', 'DOCKER-USER', ...rule], { check: false }));
  compose(['exec', '-T', 'web', 'wget', '-T', '2', '-q', '-O', '-', 'http://1.1.1.1/'], { check: false });
  const witness = blocked();
  ok(witness > 0, `témoin : une tentative de sortie vers Internet est bloquée et comptée (${witness} paquets)`);

  // --- 1. Connaissances signées, installées hors ligne des deux côtés
  const forged = readFileSync(`${demo}/bundles/1.tar`);
  forged[forged.indexOf('nodejs')] ^= 1;
  writeFileSync(`${demo}/bundles/faux.tar`, forged, { mode: 0o644 });
  ok(install('faux').status !== 0 && catalogue('faux').status !== 0 && readdirSync(`${demo}/installee/db`).length === 0, 'bundle modifié d\'un octet : refusé par l\'hôte de l\'agent et par le serveur');
  ok(catalogue(1, 'horizon').status !== 0 && sql('SELECT count(*) FROM bundles') === '0', 'import tenté avec le rôle de l\'application : refusé');
  const [host, server] = [install(1), catalogue(1)];
  ok(host.status === 0 && server.status === 0, `même bundle signé installé sur l'hôte et sur le serveur, sans réseau ${host.status || server.status ? host.out + server.out : ''}`);

  // --- 2. Une personne rattache son code et lit son premier plan
  const connection = (await call(ui, 'POST', `${base}/connections`, { name: 'gitlab-int', pool_id: a.pool, type: 'gitlab', base_url: `https://${gitHost}:${gitPort}` })).body.data.id;
  await ui.goto(page);
  await ui.getByTestId('headline').waitFor();
  await until('premier plan', async () => (await plan()).computed_at);
  await ui.reload();
  await ui.getByTestId('horizon-soon').getByText('Rattacher le code de l\'application').waitFor();
  await ui.getByTestId('gaps').getByText('Version en production inconnue').waitFor();
  ok(await ui.locator('[data-tone=positive]').count() === 0, 'application vide : aucune mention favorable, ce qui manque est listé');
  await shot(ui, '01-plan-vide');
  await ui.goto(`${origin}/o/${a.org}/connections`);
  configure('alpha-1', await ui.getByTestId('agent-config').textContent(), 'equipe/boutique');
  enroll('alpha-1', (await call(ui, 'POST', `${base}/pools/${a.pool}/enrollment-tokens`, {})).body.data.token);
  start('alpha-1');
  await until('agent prêt', async () => (await get(`${base}/connections/${connection}`)).agents_ready === 1);
  await call(ui, 'POST', `${base}/connections/${connection}/verify`, {});
  await until('connexion vérifiée', async () => (await get(`${base}/connections/${connection}`)).status === 'verified');
  await ui.goto(`${origin}/o/${a.org}/alerts`);
  await ui.getByRole('button', { name: 'Autoriser' }).click();
  await ui.getByTestId('watch').getByText('Réévaluation active').waitFor();
  await ui.getByRole('switch', { name: 'Recevoir les alertes par e-mail' }).click();
  await ui.getByText('Préférence enregistrée.').waitFor();
  ok(true, 'pool antérieur à M1 : réévaluation autorisée depuis la page Alertes');
  // Rattacher suffit : la veille lance seule la première analyse.
  await call(ui, 'POST', `${base}/applications/${app}/resources`, { connection_id: connection, project_key: '42', role: 'backend' });
  const first = await settled('première analyse lancée par la veille', (p) => p.sources[0]?.commit === v1 && p.support.length > 0);
  ok(first.actions.every((x) => x.target?.name !== 'lodash') && first.actions.some((x) => x.kind === 'replace_secret' && x.horizon === 'now'), 'dépôt rattaché : analysé sans autre clic ; secret à remplacer maintenant ; aucune faille de lodash connue à cette date');
  ok(first.support.some((s) => s.product === 'nodejs' && s.state === 'ended' && s.eol_at === '2026-04-30'), 'Node.js 20 lu dans le code : support terminé le 30 avril 2026');

  // --- 3. Déclarer la production à la main
  await ui.goto(`${page}/versions`);
  await ui.getByRole('button', { name: 'Nouvel environnement' }).click();
  await box.getByRole('button', { name: 'Créer' }).click();
  await ui.getByRole('button', { name: 'Déclarer une version' }).click();
  await box.getByRole('button', { name: /Utiliser le dernier commit/ }).click();
  await shot(ui, '02-declarer-une-version');
  await box.getByRole('button', { name: 'Déclarer une version' }).click();
  await ui.getByTestId('deployments').getByText('Déclaré').waitFor();
  const declared = await settled('production déclarée', (p) => production(p)?.services[0]?.reference === v1);
  ok(production(declared).services[0].evidence === 'declared' && declared.not_evaluated.some((g) => g.code === 'build_not_observed'), 'production déclarée par une personne : preuve « déclarée », contenu de l\'image signalé comme non vu');

  // --- 4. La CI apporte l'inventaire de l'image et annonce le déploiement, avec les commandes affichées
  await ui.getByRole('link', { name: 'Accès CI' }).click();
  await ui.getByRole('button', { name: 'Nouveau jeton' }).click();
  await box.getByLabel('Nom').fill('ci-boutique');
  await box.getByRole('button', { name: 'Créer' }).click();
  const token = await ui.getByTestId('machine-token').textContent();
  await box.getByRole('button', { name: 'Fermer' }).click();
  await ui.getByTestId('tokens').getByText('ci-boutique').waitFor();
  await box.waitFor({ state: 'hidden' });
  ok(!(await ui.content()).includes(token), 'jeton de CI affiché une seule fois');
  await shot(ui, '03-acces-ci');
  const commands = (await ui.getByTestId('example').textContent()).replaceAll("--proto '=https'", "--proto '=http'"); // boucle locale sans TLS
  const [importing, deploying] = commands.split('# Après une mise en ligne réussie');
  const build = (tag, version) => {
    const dir = `${work}/image`;
    mkdirSync(`${dir}/node_modules/lodash`, { recursive: true });
    writeFileSync(`${dir}/node_modules/lodash/package.json`, JSON.stringify({ name: 'lodash', version, license: 'MIT' }));
    writeFileSync(`${dir}/Dockerfile`, 'FROM node:20-alpine\nCOPY node_modules /app/node_modules\n');
    exec('docker', ['build', '-q', '-t', `${registry}/equipe/boutique:${tag}`, dir]);
    exec('docker', ['push', '-q', `${registry}/equipe/boutique:${tag}`]);
    return exec('docker', ['inspect', '-f', '{{index .RepoDigests 0}}', `${registry}/equipe/boutique:${tag}`]).stdout.split('@')[1];
  };
  const ci = (script, digest, commit, secret = token) => {
    const r = spawnSync('bash', ['-euo', 'pipefail', '-c', script], { cwd: work, encoding: 'utf8', env: { PATH: `${demo}/tools:${process.env.PATH}`, HOME: work, SYFT_REGISTRY_INSECURE_USE_HTTP: 'true', SYFT_CHECK_FOR_APP_UPDATE: 'false', APPGUARDIAN_TOKEN: secret, IMAGE: `${registry}/equipe/boutique`, DIGEST: digest, COMMIT: commit } });
    return { status: r.status, out: r.stdout + r.stderr };
  };
  exec('docker', ['rm', '-f', `${project}-registry`], { check: false });
  exec('docker', ['run', '-d', '--name', `${project}-registry`, '-p', `${registry}:5000`, 'registry:2']);
  try {
    const d1 = build('v1', '4.17.15');
    const sent = ci(importing, d1, v1);
    ok(sent.status === 0, `SBOM produite par Syft depuis le registre et envoyée par curl ${sent.status ? sent.out.slice(-600) : ''}`);
    const attested = ci(deploying, d1, v1);
    ok(attested.status === 0, `déploiement annoncé par la CI ${attested.status ? attested.out.slice(-600) : ''}`);
    ok(ci(importing, d1, v1, `${token.slice(0, -2)}xx`).status !== 0 && ci(deploying.replace('production', 'recette'), d1, v1).status !== 0, 'jeton faux ou environnement inconnu : refusé');
    const observed = await settled('image évaluée', (p) => production(p).services.some((s) => s.subject === 'image' && ['complete', 'partial'].includes(s.state)) && p.support.some((s) => s.product === 'alpine-linux'));
    const received = (await get(`${base}/applications/${app}/imports`))[0];
    ok(received.subject_verified && received.generator === 'syft 1.58.0', `le document prouve l'image dont il parle (${received.generator}, CycloneDX ${received.spec_version})`);
    const apk = received.evaluation.ecosystems.find((e) => e.ecosystem === 'apk');
    const generic = received.evaluation.ecosystems.find((e) => e.ecosystem === 'generic');
    ok(apk.state === 'complete' && apk.packages > 10 && generic.state === 'partial' && generic.not_evaluated === generic.packages, `système Alpine évalué (${apk.packages} paquets) ; exécutable Node.js hors paquets déclaré non évalué`);
    ok(observed.actions.some((x) => x.kind === 'upgrade_system') && !observed.actions.some((x) => x.kind === 'redeploy'), 'failles livrées avec l\'image de base (npm, Alpine) : reconstruire l\'image, et non remettre le code en ligne');
    ok(observed.not_evaluated.some((g) => g.code === 'environment_limited' && g.detail === 'package_not_recognised'), 'cette limite remonte jusqu\'au plan');
    ok(observed.support.some((s) => s.product === 'alpine-linux' && s.state === 'ending'), `Alpine 3.23 trouvée dans l'image seulement : fin de support dans l'année`);
    await ui.goto(`${page}/versions`);
    await ui.getByTestId('imports').getByText('Évaluée en partie').click();
    await ui.getByTestId('imports').getByText('Image vérifiée').waitFor();
    await shot(ui, '04-versions-et-inventaire');

    // --- 5. De nouvelles failles paraissent : aucune activité Git
    const reads = { ...gitlab.seen };
    const before = new Set((await get(`${base}/notifications?limit=100`)).map((n) => n.id));
    const update = install(2);
    ok(update.status === 0 && catalogue(2).status === 0 && install(1).status !== 0, `nouvelle base installée pendant que l'agent travaille ; retour à l'ancienne refusé ${update.status ? update.out : ''}`);
    const at = Date.now();
    const alerted = await settled('nouvelles failles détectées', (p) => p.actions.some((x) => x.target?.name === 'lodash' && x.horizon === 'now' && x.places.length >= 2));
    const action = alerted.actions.find((x) => x.target?.name === 'lodash');
    ok(JSON.stringify(gitlab.seen) === JSON.stringify(reads), `failles de lodash détectées ${((Date.now() - at) / 1000).toFixed(0)} s après l'arrivée de la base, sans aucune lecture du dépôt Git`);
    ok(action.rules.includes('exposed_in_production') && action.target.from.includes('4.17.15') && action.eligibility === 'eligible', `une seule action pour le code et la production : ${action.target.from} vers ${action.target.to}, ${action.vulnerabilities} faille(s), éligible à une correction en M2`);
    ok(action.target.complete, 'la version visée corrige toutes les failles connues');
    await sleep(15_000); // le temps que toutes les évaluations en attente arrivent
    const fresh = (await all(ui, `${base}/notifications`)).filter((n) => !before.has(n.id));
    const [topics, distinct] = sql("SELECT count(*), count(DISTINCT subject) FROM notification_events WHERE kind = 'vulnerability' AND closed_at IS NULL AND data->'packages' ? 'lodash'").trim().split('|').map(Number);
    ok(topics === action.vulnerabilities && distinct === topics, `un seul sujet d'alerte par faille malgré deux lieux touchés : ${topics}`);
    ok(fresh.length === 1 && fresh[0].kind === 'vulnerability_summary' && fresh[0].data.first === false && fresh[0].data.count >= topics, `au-delà de cinq nouvelles failles, un seul message : ${fresh.map((n) => `${n.kind} ${n.data.count ?? ''}`).join(', ')}`);
    await compose(['exec', '-T', 'db', 'psql', '-U', 'guardian_bootstrap', '-d', 'guardian', '-c', 'UPDATE application_watch SET dirty_at = clock_timestamp()']);
    await sleep(12_000);
    ok((await all(ui, `${base}/notifications`)).length === before.size + 1, 'plan recalculé : aucune nouvelle alerte');
    await ui.goto(page);
    await ui.getByTestId('horizon-now').getByText(/Mettre à jour lodash/).waitFor();
    await shot(ui, '05-plan-de-maintenance');
    ok((await a11y(ui)).length === 0, 'plan : titres, boutons, liens et tableaux nommés');
    await ui.getByTestId('horizon-now').locator('[data-testid=action]', { hasText: 'lodash' }).getByRole('link', { name: /détail/ }).click();
    await ui.getByTestId('problems').getByText('CVE-').first().waitFor();
    ok((await ui.getByTestId('eligibility').textContent()).includes('Rien n\'est modifié'), 'détail pour l\'expert : failles, règles et versions ; aucune correction proposée en M1');
    await shot(ui, '06-action-preuves');
    await ui.getByRole('link', { name: 'Alertes' }).click();
    await ui.getByTestId('alerts').getByText(/nouvelles? failles? connues?/).first().waitFor();
    await ui.getByTestId('watch').getByText('Réévaluation active').waitFor();
    await shot(ui, '07-alertes');
    const mail = await until('e-mail reçu', async () => relay.messages.find((m) => /^To: owner@alpha\.example/m.test(m)));
    ok(relay.messages.every((m) => /^To: owner@alpha\.example/m.test(m)) && !relay.messages.some((m) => m.includes(canary) || m.includes('src/config.js')), `alertes reçues par le relais SMTP, pour la seule personne qui l'a demandé, sans chemin ni secret (${relay.messages.length} messages)`);
    ok(mail.includes('Message-ID'), 'message identifié : une répétition serait reconnaissable');
    await ui.getByRole('button', { name: 'Marquer comme lue' }).first().click();
    ok((await plan()).actions.some((x) => x.target?.name === 'lodash'), 'alerte lue : l\'action reste dans le plan');

    // --- 6. Le code est corrigé ; la production ne l'est pas encore
    const v2 = gitlab.commit('42', 'equipe/boutique', { ...files('4.18.1'), 'src/config.js': '// SYNTHETIC : secret retiré\n' });
    const resource = (await get(`${base}/applications/${app}/resources`))[0].id;
    await call(ui, 'POST', `${base}/applications/${app}/scans`, { resource_id: resource });
    const pending = await settled('code corrigé analysé', (p) => p.sources[0].commit === v2 && p.actions.some((x) => x.kind === 'redeploy'));
    ok(production(pending).services.every((s) => s.matches_source === false) && !pending.actions.some((x) => x.kind === 'upgrade_package' && x.target?.name === 'lodash'), `corrigé dans le code mais pas en ligne : le plan demande de mettre en ligne, pas de corriger`);
    await ui.goto(page);
    await ui.getByTestId('horizon-now').getByText(/Mettre en ligne la version déjà corrigée/).waitFor();
    await shot(ui, '08-corrige-mais-pas-en-ligne');

    // --- 7. Perte de couverture : rien n'est clos
    const exposures = async (status) => (await all(ui, `${base}/applications/${app}/exposures?status=${status}`)).filter((e) => e.package === 'lodash');
    const count = (await exposures('open')).length;
    const d2 = build('v2', '4.18.1');
    ok(ci(importing.replace('@1.6', '@1.5'), d2, v2).status === 0 && ci(deploying, d2, v2).status === 0, 'nouvelle image en ligne, inventaire dans un format lisible mais non qualifié (CycloneDX 1.5)');
    await settled('image v2 évaluée', (p) => production(p).services.some((s) => d2.endsWith(s.reference) && s.state === 'partial'));
    const kept = await until('expositions revues', async () => { const e = await exposures('open'); return e.every((x) => x.reason !== null && x.reason !== 'evaluation_pending') && e; });
    ok(kept.length === count && count > 0, `lodash n'apparaît plus, mais le format n'est pas qualifié : ${count} expositions conservées, motif « ${kept[0].reason} »`);
    ok(ci(importing, d2, v2).status === 0, 'même image, inventaire au format qualifié');
    const done = await settled('exposition close', (p) => !p.actions.some((x) => x.kind === 'redeploy'));
    ok((await exposures('open')).length === 0 && (await exposures('closed')).length === count && done.completed.some((x) => x.kind === 'redeploy'), 'absence prouvée par une évaluation couvrante : expositions closes, action terminée');
    await ui.goto(page);
    await ui.getByTestId('completed').waitFor();
    await shot(ui, '09-apres-mise-en-ligne');
    ok(sql("SELECT count(*) FROM notification_events WHERE kind = 'vulnerability' AND closed_at IS NULL AND data->'packages' ? 'lodash'").trim() === '0', 'alertes de lodash closes d\'elles-mêmes');

    // --- 8. Isolation et confidentialité
    const foreign = [`${base}/applications/${app}/maintenance`, `/orgs/${b.org}/applications/${app}/maintenance`, `/orgs/${b.org}/maintenance-actions/${action.id}`, `/orgs/${b.org}/applications/${app}/exposures`, `/orgs/${b.org}/applications/${app}/imports`, `/orgs/${b.org}/applications/${app}/deployments`, `/orgs/${b.org}/notifications?application_id=${app}`];
    const answers = await Promise.all(foreign.map((p) => call(beta, 'GET', p)));
    ok(answers.every((r) => r.status === 404 || r.body.data?.length === 0) && answers.slice(0, 3).every((r) => r.status === 404), 'plan, actions, expositions, inventaires, déploiements et alertes de A : invisibles pour B');
    const dump = compose(['exec', '-T', 'db', 'pg_dump', '-U', 'guardian_bootstrap', 'guardian']).stdout;
    const logs = compose(['logs', '--no-color']).out + agentLogs() + launcherOutput();
    for (const [label, needle] of [['jeton de CI', token], ['secret du dépôt', canary], ['jeton GitLab', gitToken], ['mot de passe', password]]) ok(!dump.includes(needle) && !logs.includes(needle), `canari « ${label} » absent de la base et des journaux`);
    ok(dump.includes('ci-boutique') && !/SQLSTATE\[/.test(logs), 'témoin : la recherche porte sur des contenus réels ; aucun message SQL brut');
    ok(problems.length === 0, `aucune violation CSP, erreur JavaScript ni requête externe ${problems.join(' | ')}`);

    ok(blocked() === witness, 'hors ligne : depuis le témoin, ni l\'agent ni le serveur n\'ont tenté la moindre connexion vers Internet');

    // --- 9. Une veille arrêtée se voit
    exec('docker', ['stop', '-t', '5', `${project}-alpha-1`]);
    await until('agent vu hors ligne', async () => (await get(`${base}/watch`)).pools.some((p) => p.recalculation === 'no_agent'), 150);
    await ui.goto(`${origin}/o/${a.org}/alerts`);
    await ui.getByTestId('watch').getByText('Aucun agent en ligne').waitFor();
    ok(true, 'agent arrêté : la surveillance est annoncée interrompue');
    await shot(ui, '10-veille-interrompue');
  } finally { exec('docker', ['rm', '-f', '-v', `${project}-registry`], { check: false }); }
}
