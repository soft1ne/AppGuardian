// Démonstration de la phase 3, de l'interface aux scanners réels. Lancer par scripts/demo-scan.sh. Données SYNTHETIC.
// Réels : navigateur, serveur, agents en conteneur, Git sur TLS, gVisor, Trivy, Syft, Gitleaks. Simulée : l'API GitLab (gitlab.mjs).
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { resolve } from 'node:path';
import { chromium } from 'playwright';
import { startGitLab } from './gitlab.mjs';

const root = resolve(import.meta.dirname, '../..');
const work = `${root}/.cache/scan`;
const demo = process.env.GUARDIAN_DEMO_DIR;
const origin = 'http://127.0.0.1:18084';
const project = 'guardian-scan';
const password = `SYNTHETIC-${crypto.randomUUID()}`;
const hex = () => crypto.randomUUID().replaceAll('-', '');
// Canaris assemblés à l'exécution : aucune valeur ressemblant à un secret dans le dépôt.
const canary = `glpat-${hex().slice(0, 20)}`;
const gitToken = `SYNTHETIC-lecture-${hex()}`;
const gitHost = 'gitlab.synthetic.test';
const versions = Object.fromEntries(readFileSync(`${root}/versions.lock`, 'utf8').split('\n').filter((l) => /^[A-Z]/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const env = { ...process.env, ...versions, GUARDIAN_BIND: '127.0.0.1:18084', GUARDIAN_URL: origin, GUARDIAN_SECRETS_DIR: `${work}/secrets`, GUARDIAN_INSTALLATION: 'scan', GUARDIAN_LEASE_SECONDS: '20', GUARDIAN_RETRY_DELAYS: '1,1', GUARDIAN_RETRY_JITTER: '0', GUARDIAN_OUTBOX_REDISPATCH: '20' };
const exec = (cmd, args, { input, check = true } = {}) => {
  const r = spawnSync(cmd, args, { env, input, encoding: 'utf8', maxBuffer: 256 << 20 });
  if (check && r.status !== 0) throw new Error(`${cmd} ${args.slice(0, 6).join(' ')} → ${r.status}\n${r.stdout}${r.stderr}`);
  return { status: r.status, out: r.stdout + r.stderr, stdout: r.stdout.trim() };
};
const compose = (args, options) => exec('docker', ['compose', '-p', project, '-f', `${root}/deploy/compose.yaml`, '-f', `${root}/deploy/compose.dev.yaml`, ...args], options);
const sql = (query) => compose(['exec', '-T', 'db', 'psql', '-qtAX', '-v', 'ON_ERROR_STOP=1', '-U', 'guardian_bootstrap', '-d', 'guardian'], { input: query }).stdout;
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const started = Date.now();
let checks = 0;
const ok = (condition, label) => {
  if (!condition) throw new Error(`ÉCHEC : ${label}`);
  checks++;
  console.log(`[${((Date.now() - started) / 1000).toFixed(0).padStart(3)} s] OK ${label}`);
};
const until = async (label, probe, seconds = 60) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(400)) { const value = await probe(); if (value) return value; }
  throw new Error(`ÉCHEC (délai) : ${label}`);
};

// --- lanceur de scanners : service de l'hôte
let launcher;
let launcherLog = '';
const socketDir = `${demo}/run`;
async function startLauncher(database, maxAge = '8760h') {
  writeFileSync(`${demo}/sandbox.yaml`, `socket: ${socketDir}/scan.sock\nagent_uid: 10001\nrunsc: ${process.env.GUARDIAN_DEMO_RUNSC}\ntools_dir: ${demo}/tools\ntrivy_db_dir: ${demo}/${database}\nstate_dir: ${demo}/state\nmax_db_age: ${maxAge}\nconcurrency: 2\n`, { mode: 0o600 });
  launcher = spawn(`${demo}/guardian-sandbox`, ['serve', '--config', `${demo}/sandbox.yaml`], { stdio: ['ignore', 'ignore', 'pipe'] });
  const process_ = launcher;
  launcher.stderr.on('data', (d) => { launcherLog += d; });
  await until('lanceur prêt', async () => {
    if (process_.exitCode !== null) throw new Error(`lanceur arrêté : ${launcherLog.slice(-2000)}`);
    return new Promise((r) => { const s = connect(`${socketDir}/scan.sock`, () => { s.destroy(); r(true); }); s.on('error', () => r(false)); });
  }, 60);
}
async function stopLauncher() {
  if (!launcher || launcher.exitCode !== null) return;
  const done = new Promise((r) => launcher.once('exit', r));
  launcher.kill('SIGTERM');
  await done;
}

// --- agents
const agents = new Set();
let agentLogs = '';
const gateway = () => exec('docker', ['network', 'inspect', 'bridge', '-f', '{{(index .IPAM.Config 0).Gateway}}']).stdout;
function configure(name, snippet, projects, extra = '') {
  const dir = `${work}/${name}`;
  mkdirSync(dir, { recursive: true });
  // Le bloc « security » copié de l'interface est complété par les seuls réglages propres à l'hôte.
  const config = snippet.replace('security:\n', `security:\n  allowed_job_types: [connection.verify, repository.scan]\n${extra}`).replace('projects: [groupe/projet]', `projects: [${projects}]\n    ca_file: /etc/guardian/gitlab-ca.pem`);
  writeFileSync(`${dir}/agent.yaml`, `server_url: http://web:8080\nallow_insecure_http: true\nagent_name: ${name}\ntoken_file: /var/lib/guardian-agent/token\nconcurrency: 2\nshutdown_grace: 5s\nnetwork: {offline: true}\nsandbox: {socket: /run/guardian-sandbox/scan.sock}\n${config}\n`);
  writeFileSync(`${dir}/gitlab_read_token`, `${gitToken}\n`);
  copyFileSync(`${work}/gitlab/ca.pem`, `${dir}/gitlab-ca.pem`);
  for (const f of ['agent.yaml', 'gitlab_read_token', 'gitlab-ca.pem']) { exec('chown', ['10001:10001', `${dir}/${f}`]); chmodSync(`${dir}/${f}`, 0o400); }
}
const agentArgs = (name) => ['--network', `${project}_edge`, '--add-host', `${gitHost}:${gateway()}`, '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '2g', '--pids-limit', '256',
  '-v', `${work}/${name}/agent.yaml:/etc/guardian/agent.yaml:ro`, '-v', `${work}/${name}/gitlab-ca.pem:/etc/guardian/gitlab-ca.pem:ro`, '-v', `${work}/${name}/gitlab_read_token:/run/secrets/gitlab_read_token:ro`, '-v', `${socketDir}:/run/guardian-sandbox:ro`, '-v', `${project}-${name}:/var/lib/guardian-agent`];
function enroll(name, token) {
  agents.add(name);
  exec('docker', ['run', '--rm', '-i', ...agentArgs(name), 'appguardian/agent:demo', 'enroll'], { input: `${token}\n` });
}
const start = (name) => exec('docker', ['run', '-d', '--name', `${project}-${name}`, ...agentArgs(name), 'appguardian/agent:demo']);
const machine = async (token, path, body) => {
  const r = await fetch(`${origin}/api/v1/agents/${path}`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
};
const act = (token, l, verb, body = {}) => machine(token, `jobs/${l.job_id}/attempts/${l.attempt_id}/${verb}`, { generation: l.generation, lease_token: l.lease_token, ...body });

// --- dépôts
const fixture = (name) => readFileSync(`${root}/tests/fixtures/source-npm-composer/${name}`, 'utf8');
const big = (n) => JSON.stringify({ name: 'volumineux', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'volumineux', version: '1.0.0' }, ...Object.fromEntries(Array.from({ length: n }, (_, i) => [`node_modules/synthetic-lib-${i}`, { version: `1.${i % 50}.0`, resolved: `https://registry.invalid/synthetic-lib-${i}.tgz` }])) } });
const portail = () => ({
  'package.json': fixture('package.json'), 'package-lock.json': fixture('package-lock.json').replace('"resolved": "https://', `"resolved": "https://jeton:${canary}@`), 'composer.json': fixture('composer.json'), 'composer.lock': fixture('composer.lock'), Dockerfile: fixture('Dockerfile'),
  'src/config.py': `# SYNTHETIC\nTOKEN = "${canary}"\n`,
});

let browser;
let gitlab;
async function main() {
  rmSync(work, { recursive: true, force: true });
  mkdirSync(`${work}/captures`, { recursive: true });
  mkdirSync(socketDir, { recursive: true, mode: 0o755 });
  exec(`${root}/deploy/scripts/init-secrets.sh`, [`${work}/secrets`]);
  compose(['down', '-v', '--remove-orphans', '-t', '1']);
  gitlab = await startGitLab({ work: `${work}/gitlab`, host: gitHost, port: 18443, address: gateway(), token: gitToken });
  const first = gitlab.commit('42', 'equipe/portail', portail());
  gitlab.commit('43', 'equipe/volumineux', { 'package-lock.json': big(6000) });
  gitlab.commit('44', 'equipe/hostile', { 'bombe.bin': Buffer.alloc(200 << 20), 'package-lock.json': '{}' });
  gitlab.commit('45', 'autre/interdit', { 'a.txt': 'SYNTHETIC' });
  compose(['up', '-d', '--wait', '--wait-timeout', '120']); // synchrone : jamais pendant une attente
  await startLauncher('trivy');
  const seed = compose(['run', '--rm', '-T', '-e', `GUARDIAN_DEMO_PASSWORD=${password}`, 'horizon', 'php', 'artisan', 'db:seed', '--class=DemoSeeder', '--force']).out;
  const tenant = (slug) => { const m = seed.match(new RegExp(`${slug} organization=(\\S+) pool=(\\S+)`)); return { org: m[1], pool: m[2] }; };
  const [a, b] = [tenant('alpha'), tenant('beta')];
  ok(true, 'serveur, lanceur gVisor et hôte Git démarrés');

  // --- navigateur
  browser = await chromium.launch();
  const problems = [];
  const open = async (email) => {
    const context = await browser.newContext({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2, locale: 'fr-FR', permissions: ['clipboard-read', 'clipboard-write'] });
    const page = await context.newPage();
    page.on('console', (m) => { if (/Content.Security.Policy|Uncaught/i.test(m.text())) problems.push(m.text()); });
    page.on('pageerror', (e) => problems.push(String(e)));
    page.on('request', (r) => { if (!r.url().startsWith(origin) && !/^(data|blob):/.test(r.url())) problems.push(`requête externe ${r.url()}`); });
    await page.goto(`${origin}/login`);
    await page.getByLabel('Adresse e-mail').fill(email);
    await page.getByLabel('Mot de passe').fill(password);
    await page.getByRole('button', { name: 'Se connecter' }).click();
    await page.getByRole('heading', { name: 'Synthèse' }).waitFor();
    return page;
  };
  const call = (page, method, path, body) => page.evaluate(async ([method, path, body]) => {
    const xsrf = decodeURIComponent(document.cookie.match(/XSRF-TOKEN=([^;]*)/)?.[1] ?? '');
    const r = await fetch(`/api/v1${path}`, { method, headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-XSRF-TOKEN': xsrf }, body: body && JSON.stringify(body) });
    const text = await r.text();
    return { status: r.status, body: text ? JSON.parse(text) : null };
  }, [method, path, body]);
  const all = async (page, path) => {
    const rows = [];
    for (let cursor = ''; cursor !== null;) {
      const { body } = await call(page, 'GET', `${path}${path.includes('?') ? '&' : '?'}limit=100${cursor && `&cursor=${cursor}`}`);
      rows.push(...body.data);
      cursor = body.meta.next_cursor;
    }
    return rows;
  };
  const shot = (page, name) => page.screenshot({ path: `${work}/captures/${name}.png`, fullPage: true });
  const ui = await open('owner@alpha.example');
  const beta = await open('owner@beta.example');

  // --- 1. Déclarer la connexion
  await ui.getByRole('link', { name: 'Connexions' }).click();
  await ui.getByRole('button', { name: 'Nouvelle connexion' }).click();
  const box = ui.getByRole('dialog');
  await box.getByLabel('Nom').fill('gitlab-int');
  await box.getByLabel('Adresse de GitLab').fill(`https://${gitHost}:18443`);
  await box.getByRole('button', { name: 'Créer' }).click();
  const snippet = await ui.getByTestId('agent-config').textContent();
  ok(snippet.includes('allowed_connections') && !snippet.includes(gitToken) && await ui.locator('input[type=password]').count() === 0, 'connexion déclarée dans l\'interface ; le jeton n\'y est jamais demandé');
  await shot(ui, '01-connexion-declaree');
  const token = async (page, t) => (await call(page, 'POST', `/orgs/${t.org}/pools/${t.pool}/enrollment-tokens`, {})).body.data.token;
  configure('alpha-1', snippet, 'equipe/portail, equipe/volumineux, equipe/hostile', '  max_input_bytes: 67108864\n');
  enroll('alpha-1', await token(ui, a));
  start('alpha-1');
  await ui.getByRole('button', { name: 'Vérifier' }).and(ui.locator(':enabled')).waitFor({ timeout: 60_000 });
  await ui.getByRole('button', { name: 'Vérifier' }).click();
  const card = ui.getByTestId('connection-gitlab-int');
  await card.getByText(/Vérifiée$/).waitFor({ timeout: 60_000 });
  await card.getByText('Lecture seule').waitFor();
  ok(await card.getByText('equipe/portail').count() === 1 && await card.getByText('autre/interdit').count() === 0, 'vérification par l\'agent : droits du jeton et seuls dépôts autorisés localement');
  await shot(ui, '02-connexion-verifiee');

  // --- 2. Rattacher et analyser
  const application = async (page) => { const { body } = await call(page, 'GET', `/orgs/${(page === ui ? a : b).org}/applications`); return body.data[0].id; };
  const [appA, appB] = [await application(ui), await application(beta)];
  const pageA = `${origin}/o/${a.org}/applications/${appA}`;
  await ui.goto(pageA);
  await ui.getByTestId('scope-source').getByText(/Non évalué$/).waitFor();
  await shot(ui, '03-application-non-evaluee');
  await ui.getByRole('button', { name: 'Rattacher un dépôt' }).click();
  await box.getByLabel('Dépôt autorisé').click();
  await ui.getByRole('option', { name: 'equipe/portail' }).click();
  await shot(ui, '04-choix-du-depot');
  await box.getByRole('button', { name: 'Rattacher un dépôt' }).click();
  await ui.getByTestId('resources').getByText('equipe/portail').waitFor();
  const base = (t) => `/orgs/${t.org}`;
  const link = (page, t, app, connection, key, role = 'other') => call(page, 'POST', `${base(t)}/applications/${app}/resources`, { connection_id: connection, project_key: key, role });
  const connectionA = (await call(ui, 'GET', `${base(a)}/connections`)).body.data[0].id;
  const refused = await link(ui, a, appA, connectionA, 'autre/interdit');
  ok(refused.status === 422 && refused.body.code === 'PROJECT_NOT_ALLOWED', 'dépôt non autorisé par l\'agent : refusé par le serveur');

  const scanOf = async (page, t, id) => (await call(page, 'GET', `${base(t)}/scans/${id}`)).body.data;
  const settled = (page, t, id, seconds = 240) => until(`analyse ${id}`, async () => { const s = await scanOf(page, t, id); return s.status !== 'pending' && s; }, seconds);
  const latest = async (page, t, app) => (await call(page, 'GET', `${base(t)}/applications/${app}/scans`)).body.data[0].id;
  await ui.getByTestId('resources').getByRole('button', { name: 'Lancer une analyse' }).click();
  await ui.getByTestId('scans').getByText('En attente du résultat').waitFor();
  const s1 = await settled(ui, a, await latest(ui, a, appA));
  ok(s1.status === 'ingested' && s1.commit === first && s1.counts.cve > 10 && s1.counts.secret >= 1, `analyse réelle du commit ${first.slice(0, 12)} : ${s1.counts.libraries} dépendances, ${s1.counts.platforms} socle(s), ${s1.counts.cve} CVE, ${s1.counts.secret} secret(s)`);
  ok(s1.job_status === 'succeeded' && s1.completeness === 'partial' && s1.compliance === 'not_evaluated' && s1.scanners.find((x) => x.name === 'eol').status === 'unsupported', 'mission réussie, analyse partielle (fin de support non évaluée), conformité non évaluée');
  await ui.goto(`${origin}/o/${a.org}/scans/${s1.id}`);
  await ui.getByTestId('scanners').waitFor();
  await ui.getByTestId('secrets-scope').getByText('package-lock.json').waitFor();
  await shot(ui, '05-analyse-detail');
  await ui.goto(pageA);
  await ui.getByTestId('findings').getByText('CVE-').first().waitFor();
  await ui.getByTestId('components-platform').waitFor();
  await ui.getByTestId('components-library').waitFor();
  await shot(ui, '06-application-analysee');
  const secret = (await all(ui, `${base(a)}/findings?class=secret`)).find((f) => f.location === 'src/config.py');
  await ui.goto(`${origin}/o/${a.org}/findings/${secret.id}`);
  await ui.getByTestId('secret-notice').waitFor();
  ok(!(await ui.content()).includes(canary) && secret.severity === 'unknown', 'secret localisé par fichier et ligne ; valeur absente de la page');
  await shot(ui, '07-secret-sans-valeur');
  const lodash = (await all(ui, `${base(a)}/findings?class=cve&q=lodash`)).find((f) => f.fixed_versions.length > 0);
  await ui.goto(`${origin}/o/${a.org}/findings/${lodash.id}`);
  await ui.getByTestId('observations').waitFor();
  await shot(ui, '08-cve-et-correctif');

  // --- 3. Deux organisations, analyses simultanées, dépôt hostile, gros résultat
  const connectionB = (await call(beta, 'POST', `${base(b)}/connections`, { name: 'gitlab-int', pool_id: b.pool, type: 'gitlab', base_url: `https://${gitHost}:18443` })).body.data.id;
  configure('beta-1', snippet.replaceAll(connectionA, connectionB), 'equipe/portail, equipe/volumineux');
  enroll('beta-1', await token(beta, b));
  start('beta-1');
  await until('agent beta prêt', async () => (await call(beta, 'GET', `${base(b)}/connections/${connectionB}`)).body.data.agents_ready === 1);
  await call(beta, 'POST', `${base(b)}/connections/${connectionB}/verify`, {});
  await until('connexion beta vérifiée', async () => (await call(beta, 'GET', `${base(b)}/connections/${connectionB}`)).body.data.status === 'verified');
  const attach = async (page, t, app, connection, key) => { const r = await link(page, t, app, connection, key); if (r.status !== 201) throw new Error(JSON.stringify(r)); return r.body.data.id; };
  const [portalB, largeB, largeA, hostile] = [await attach(beta, b, appB, connectionB, '42'), await attach(beta, b, appB, connectionB, '43'), await attach(ui, a, appA, connectionA, '43'), await attach(ui, a, appA, connectionA, '44')];
  const portalA = (await call(ui, 'GET', `${base(a)}/applications/${appA}/resources`)).body.data.find((r) => r.display_name === 'equipe/portail').id;
  const launch = async (page, t, app, resource, key = crypto.randomUUID()) => { const r = await page.evaluate(async ([path, resource, key]) => { const xsrf = decodeURIComponent(document.cookie.match(/XSRF-TOKEN=([^;]*)/)?.[1] ?? ''); const x = await fetch(path, { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-XSRF-TOKEN': xsrf, 'Idempotency-Key': key }, body: JSON.stringify({ resource_id: resource }) }); return { status: x.status, body: await x.json() }; }, [`/api/v1${base(t)}/applications/${app}/scans`, resource, key]); return r; };
  const at = Date.now();
  const [bomb, bigA, bigB, sameB] = (await Promise.all([launch(ui, a, appA, hostile), launch(ui, a, appA, largeA), launch(beta, b, appB, largeB), launch(beta, b, appB, portalB)])).map((r) => r.body.data.id);
  const [rBomb, rBigA, rBigB, rSameB] = await Promise.all([settled(ui, a, bomb), settled(ui, a, bigA), settled(beta, b, bigB), settled(beta, b, sameB)]);
  ok(rBomb.status === 'aborted' && rBomb.error_code === 'LIMIT_EXCEEDED', 'dépôt hostile (200 Mio compressés en quelques Kio) : arrêté à la limite locale, état explicite');
  ok(rBigA.status === 'ingested' && rBigB.status === 'ingested' && rBigA.counts.libraries >= 6000, `missions voisines intactes, dont ${rBigA.counts.libraries} dépendances dans chaque organisation, en ${((Date.now() - at) / 1000).toFixed(0)} s`);
  ok(rBigA.artifacts.length === 2 && rBigA.artifacts.every((x) => x.size_bytes > 500_000), `gros résultats transférés comme artefacts (${rBigA.artifacts.map((x) => `${(x.size_bytes / 1048576).toFixed(1)} Mio`).join(' et ')})`);
  await ui.goto(`${origin}/o/${a.org}/scans/${bomb}`);
  await ui.getByTestId('no-result').waitFor();
  await shot(ui, '09-analyse-sans-resultat');
  const idsA = new Set((await all(ui, `${base(a)}/findings`)).map((f) => f.id));
  const mineB = await all(beta, `${base(b)}/findings`);
  ok(rSameB.commit === first && mineB.length === idsA.size && mineB.every((f) => !idsA.has(f.id)), 'même dépôt et même commit dans deux organisations : constats distincts, aucun mélange');
  const foreign = [`${base(a)}/scans/${s1.id}`, `${base(b)}/scans/${s1.id}`, `${base(b)}/findings/${secret.id}`, `${base(b)}/connections/${connectionA}`, `${base(b)}/artifacts/${s1.artifacts[0].id}/download`, `${base(b)}/applications/${appA}/components`];
  ok((await Promise.all(foreign.map((p) => call(beta, 'GET', p)))).every((r) => r.status === 404), 'analyse, constat, connexion, preuve et inventaire de A : 404 pour B');

  // --- 4. Doublons
  const key = crypto.randomUUID();
  const twice = await Promise.all([launch(ui, a, appA, portalA, key), launch(ui, a, appA, portalA, key)]);
  const created = twice.filter((r) => r.status === 202).map((r) => r.body.data.id);
  const replay = await launch(ui, a, appA, portalA, key);
  ok(new Set([...created, replay.body.data.id]).size === 1, 'double clic ou nouvel envoi : une seule analyse');
  const s2 = await settled(ui, a, replay.body.data.id);
  ok(s2.counts.new === 0 && s2.snapshot_id === s1.snapshot_id && (await all(ui, `${base(a)}/findings`)).length === idsA.size && (await call(ui, 'GET', `${base(a)}/findings/${secret.id}/observations`)).body.data.length === 2, 'même commit réanalysé : aucun constat en double, historique complété');

  // --- 5. Panne d'un scanner puis correction
  await stopLauncher();
  await startLauncher('empty');
  const fixed = gitlab.commit('42', 'equipe/portail', { 'package-lock.json': portail()['package-lock.json'].replaceAll('4.17.15', '4.17.21'), 'src/config.py': '# SYNTHETIC : jeton retiré\n' });
  const s3 = await settled(ui, a, (await launch(ui, a, appA, portalA)).body.data.id);
  const afterFailure = (await call(ui, 'GET', `${base(a)}/findings/${lodash.id}`)).body.data;
  ok(s3.job_status === 'succeeded' && s3.scanners.find((x) => x.name === 'trivy').status === 'error' && afterFailure.status === 'open' && afterFailure.last_state === 'unknown', 'Trivy en panne (base absente) : mission réussie, analyse en défaut, CVE corrigée laissée ouverte faute de preuve');
  const goneSecret = (await call(ui, 'GET', `${base(a)}/findings/${secret.id}`)).body.data;
  ok(goneSecret.status === 'resolved', 'Gitleaks a abouti : secret retiré résolu par une absence constatée');
  await ui.goto(`${origin}/o/${a.org}/scans/${s3.id}`);
  await ui.getByTestId('limits').waitFor();
  ok(/Vulnérabilité\s*Non évalué/.test(await ui.getByTestId('counts').innerText()), 'Trivy en panne : « non évalué » affiché, jamais « 0 vulnérabilité »');
  await shot(ui, '10-panne-trivy');
  await ui.goto(`${origin}/o/${a.org}/findings/${lodash.id}`);
  await ui.getByTestId('last-unknown').waitFor();
  await shot(ui, '11-cve-sans-conclusion');
  await stopLauncher();
  await startLauncher('trivy', '1h');
  const s4 = await settled(ui, a, (await launch(ui, a, appA, portalA)).body.data.id);
  ok(s4.scanners.find((x) => x.name === 'trivy').status === 'partial' && (await call(ui, 'GET', `${base(a)}/findings/${lodash.id}`)).body.data.status === 'open', 'base déclarée périmée : aucune résolution');
  await stopLauncher();
  const s5 = await settled(ui, a, (await launch(ui, a, appA, portalA)).body.data.id);
  ok(s5.status === 'aborted' && s5.completeness === null && (await call(ui, 'GET', `${base(a)}/applications/${appA}`)).body.data.source.last_scan_failed, `lanceur arrêté : mission échouée (${s5.error_code}), dernier état connu conservé et signalé`);
  await startLauncher('trivy');
  const s6 = await settled(ui, a, (await launch(ui, a, appA, portalA)).body.data.id);
  const resolved = (await call(ui, 'GET', `${base(a)}/findings/${lodash.id}`)).body.data;
  ok(s6.commit === fixed && resolved.status === 'resolved' && s6.counts.resolved > 0, `scanners rétablis : ${s6.counts.resolved} CVE résolue(s) par une analyse comparable et couvrante (dernière raison : ${resolved.last_reason ?? 'aucune'})`);
  ok((await call(beta, 'GET', `${base(b)}/findings?class=secret`)).body.data.every((f) => f.status === 'open'), 'la résolution dans A ne change rien dans B');
  await ui.goto(`${origin}/o/${a.org}/findings/${lodash.id}`);
  await ui.getByTestId('observations').waitFor();
  await shot(ui, '12-cve-resolue-historique');
  await ui.goto(`${origin}/o/${a.org}/findings/${secret.id}`);
  await ui.getByTestId('secret-notice').waitFor();
  await shot(ui, '13-secret-resolu');

  // --- 6. Agent perdu pendant l'envoi, bail expiré, retour tardif
  exec('docker', ['stop', '-t', '20', `${project}-alpha-1`]);
  const old = (await machine('x', 'enroll', { enrollment_token: await token(ui, a), name: 'ancien', protocol_version: 1, version: 'e2e', capabilities: ['git.fetch.v1', 'trivy.fs.v1', 'syft.dir.v1', 'gitleaks.dir.v1', `connection.${connectionA}`] })).body.token;
  const lostScan = (await launch(ui, a, appA, portalA)).body.data.id;
  const lease = await until('mission prise par l\'ancien agent', async () => (await machine(old, 'jobs/claim', { capacity: 1, job_types: ['repository.scan'], capabilities: ['git.fetch.v1', 'trivy.fs.v1', 'syft.dir.v1', 'gitleaks.dir.v1', `connection.${connectionA}`], supported_schema_versions: [1], wait_seconds: 0 })).body, 45);
  await act(old, lease, 'start');
  const storage = () => sql(`SELECT used_bytes FROM organization_storage WHERE organization_id = '${a.org}'`);
  const before = storage();
  const half = Buffer.alloc(512 << 10, 'a');
  await new Promise((done) => {
    const socket = connect(18084, '127.0.0.1', () => {
      socket.write(`PUT /api/v1/agents/jobs/${lease.job_id}/attempts/${lease.attempt_id}/artifacts/inventory.ndjson HTTP/1.1\r\nHost: 127.0.0.1:18084\r\nAuthorization: Bearer ${old}\r\nContent-Type: application/octet-stream\r\nContent-Length: ${half.length * 2}\r\nX-Content-SHA256: ${createHash('sha256').update(Buffer.concat([half, half])).digest('hex')}\r\nX-Content-Size: ${half.length * 2}\r\nX-Lease-Generation: ${lease.generation}\r\nX-Lease-Token: ${lease.lease_token}\r\n\r\n`);
      socket.write(half, () => setTimeout(() => { socket.destroy(); done(); }, 1500));
    });
    socket.on('error', () => undefined);
  });
  exec('docker', ['start', `${project}-alpha-1`]);
  const s7 = await settled(ui, a, lostScan);
  // L'attente longue de l'agent arrêté peut avoir pris la mission : réponse non remise, rendue aussitôt, d'où une éventuelle troisième tentative.
  const attempts = (await call(ui, 'GET', `${base(a)}/jobs/${lease.job_id}`)).body.data.attempts;
  ok(s7.status === 'ingested' && attempts[0].agent_name === 'alpha-1' && attempts[0].status === 'succeeded' && attempts[1].id === lease.attempt_id && attempts[1].status === 'expired', 'agent perdu au milieu de l\'envoi : bail expiré, mission reprise et terminée par un autre agent');
  const late = await act(old, lease, 'fail', { error_code: 'INVALID_INPUT', retryable: false });
  const lateValid = await act(old, lease, 'heartbeat', {});
  ok(late.status === 409 && late.body.code === 'LEASE_LOST' && lateValid.status === 409 && lateValid.body.code === 'LEASE_LOST', 'retour tardif de l\'ancien agent refusé (LEASE_LOST)');
  const usage = () => sql(`SELECT s.used_bytes = coalesce((SELECT sum(size_bytes) FROM artifacts a WHERE a.organization_id = s.organization_id AND a.state <> 'expired'), 0) FROM organization_storage s WHERE organization_id = '${a.org}'`);
  ok(sql(`SELECT count(*) FROM artifacts WHERE job_attempt_id = '${lease.attempt_id}' AND state = 'ready'`) === '0' && usage() === 't', `envoi interrompu : rien de publié, stockage exact (${before} octets avant)`);

  // --- 7. Quota et purge
  const artisan = (...args) => compose(['exec', '-T', 'api', 'php', 'artisan', ...args]);
  artisan('guardian:storage-quota', b.org, '1');
  const q1 = await settled(beta, b, (await launch(beta, b, appB, largeB)).body.data.id);
  const a8 = await settled(ui, a, (await launch(ui, a, appA, portalA)).body.data.id);
  ok(q1.error_code === 'STORAGE_QUOTA_EXCEEDED' && a8.status === 'ingested', 'quota de B atteint : refus explicite pour B, aucun effet sur A');
  artisan('guardian:storage-quota', b.org, '5120');
  const files = () => Number(compose(['exec', '-T', 'api', 'sh', '-c', 'find /var/lib/guardian/artifacts -type f | wc -l']).stdout);
  const ready = () => Number(sql("SELECT count(*) FROM artifacts WHERE state <> 'expired'"));
  sql("UPDATE artifacts SET expires_at = clock_timestamp() WHERE kind = 'inventory'");
  const expiring = Number(sql("SELECT count(*) FROM artifacts WHERE kind = 'inventory' AND state = 'ready'"));
  compose(['exec', '-T', 'scheduler', 'php'], { input: "<?php require '/app/vendor/autoload.php'; $a = require '/app/bootstrap/app.php'; $a->make(Illuminate\\Contracts\\Console\\Kernel::class)->bootstrap(); app(App\\Domain\\Jobs\\ArtifactIntake::class)->purge();" });
  ok(expiring > 5 && files() === ready() && sql("SELECT count(*) FROM artifacts WHERE kind = 'inventory' AND state = 'ready'") === '0' && usage() === 't', `purge : ${expiring} inventaires échus supprimés du disque, SBOM et compteur de stockage exacts`);
  ok((await call(ui, 'GET', `${base(a)}/applications/${appA}/components?type=library`)).body.data.length > 0, 'résultats normalisés toujours consultables après la purge');

  await ui.goto(`${origin}/o/${a.org}/overview`);
  await ui.getByTestId('open-findings').waitFor();
  await shot(ui, '14-synthese');
  await ui.goto(`${origin}/o/${a.org}/findings`);
  await ui.getByTestId('findings').waitFor();
  await shot(ui, '15-constats');

  // --- 8. Canaris : base, fichiers, journaux, réponses
  for (const name of agents) agentLogs += exec('docker', ['logs', `${project}-${name}`]).out;
  const dump = compose(['exec', '-T', 'db', 'pg_dump', '-U', 'guardian_bootstrap', 'guardian']).stdout;
  const stored = (needle) => compose(['exec', '-T', 'api', 'grep', '-rlF', needle, '/var/lib/guardian/artifacts'], { check: false }).stdout;
  const logs = compose(['logs', '--no-color']).out + agentLogs + launcherLog;
  const api = JSON.stringify([await all(ui, `${base(a)}/findings`), await all(beta, `${base(b)}/findings`), await all(ui, `${base(a)}/applications/${appA}/components?q=lodash`), s1, s2, s6]);
  ok(dump.includes('src/config.py') && logs.length > 5000, 'témoins : la recherche porte bien sur des contenus réels');
  for (const [label, needle] of [['secret du dépôt', canary], ['jeton GitLab', gitToken], ['mot de passe', password]]) {
    ok(!dump.includes(needle) && stored(needle) === '' && !logs.includes(needle) && !api.includes(needle), `canari « ${label} » absent de la base, des artefacts, des journaux et de l'API`);
  }
  ok(!/(agt|enr|lse)_[A-Za-z0-9_-]{20}/.test(logs) && !/SQLSTATE\[/.test(logs), 'aucun jeton machine ni message SQL brut dans les journaux');
  ok(gitlab.seen.refused === 0 && gitlab.seen.git > 0, `hôte Git : ${gitlab.seen.api} appels d'API et ${gitlab.seen.git} lectures, tous authentifiés`);
  ok(problems.length === 0, `aucune violation CSP, erreur JavaScript ni requête externe ${problems.join(' | ')}`);
  await stopLauncher();
  ok(readdirSync(`${demo}/state/work`).length === 0, 'lanceur arrêté : aucun fichier de dépôt restant sur l\'hôte');
  console.log(`\n${checks} contrôles réussis en ${((Date.now() - started) / 1000).toFixed(0)} s. Captures : .cache/scan/captures/`);
}

try { await main(); } catch (error) {
  console.error(error.stack);
  console.error(compose(['logs', '--no-color', '--tail', '15'], { check: false }).out.slice(-5000));
  for (const name of agents) console.error(name, exec('docker', ['logs', '--tail', '15', `${project}-${name}`], { check: false }).out);
  console.error(launcherLog.slice(-2500));
  process.exitCode = 1;
} finally {
  await browser?.close();
  await stopLauncher();
  gitlab?.close();
  for (const name of agents) { exec('docker', ['rm', '-f', `${project}-${name}`], { check: false }); exec('docker', ['volume', 'rm', '-f', `${project}-${name}`], { check: false }); }
  compose(['down', '-v', '--remove-orphans', '-t', '2'], { check: false });
  for (const dir of ['alpha-1', 'beta-1', 'gitlab', 'secrets']) rmSync(`${work}/${dir}`, { recursive: true, force: true });
}
