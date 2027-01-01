// Démonstration de bout en bout (dossier 17.1) sur la pile Compose réelle : navigateur, agents en conteneur, pannes réelles.
// Images requises : deploy/scripts/build.sh demo. Données SYNTHETIC. Options : --keep conserve la pile.
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { chromium } from 'playwright';

const root = resolve(import.meta.dirname, '../..');
const work = `${root}/.cache/e2e`;
const origin = 'http://127.0.0.1:18080';
const project = 'guardian-e2e';
const password = `SYNTHETIC-${crypto.randomUUID()}`;
const versions = Object.fromEntries(readFileSync(`${root}/versions.lock`, 'utf8').split('\n').filter((l) => /^[A-Z]/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const env = {
  ...process.env, ...versions, GUARDIAN_BIND: '127.0.0.1:18080', GUARDIAN_URL: origin, GUARDIAN_SECRETS_DIR: `${work}/secrets`, GUARDIAN_INSTALLATION: 'e2e',
  GUARDIAN_LEASE_SECONDS: '6', GUARDIAN_RETRY_DELAYS: '1,1', GUARDIAN_RETRY_JITTER: '0', GUARDIAN_OUTBOX_REDISPATCH: '8',
};
const exec = (cmd, args, { input, check = true } = {}) => {
  const r = spawnSync(cmd, args, { env, input, encoding: 'utf8', maxBuffer: 64 << 20 });
  if (check && r.status !== 0) throw new Error(`${cmd} ${args.slice(0, 6).join(' ')} → ${r.status}\n${r.stdout}${r.stderr}`);
  return { status: r.status, out: r.stdout + r.stderr, stdout: r.stdout.trim() };
};
const compose = (...args) => exec('docker', ['compose', '-p', project, '-f', `${root}/deploy/compose.yaml`, '-f', `${root}/deploy/compose.dev.yaml`, ...args]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const started = Date.now();
let checks = 0;
const ok = (condition, label) => {
  if (!condition) throw new Error(`ÉCHEC : ${label}`);
  checks++;
  console.log(`[${((Date.now() - started) / 1000).toFixed(0).padStart(3)} s] OK ${label}`);
};
const until = async (label, probe, seconds = 40) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(300)) {
    const value = await probe();
    if (value) return value;
  }
  throw new Error(`ÉCHEC (délai) : ${label}`);
};

// --- agents
const agents = [];
const agentLogs = [];
function agentConfig(name) {
  writeFileSync(`${work}/${name}.yaml`, `server_url: http://web:8080\nallow_insecure_http: true\nagent_name: ${name}\ntoken_file: /var/lib/guardian-agent/token\nconcurrency: 2\nshutdown_grace: 5s\nsecurity:\n  allowed_job_types: [diagnostic.ping]\nnetwork: {offline: true}\n`);
  chmodSync(`${work}/${name}.yaml`, 0o644);
}
const agentArgs = (name) => ['--network', `${project}_edge`, '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '-v', `${work}/${name}.yaml:/etc/guardian/agent.yaml:ro`, '-v', `${project}-${name}:/var/lib/guardian-agent`];
function enrollAgent(name, token) {
  agentConfig(name);
  agents.push(name);
  return exec('docker', ['run', '--rm', '-i', ...agentArgs(name), 'appguardian/agent:demo', 'enroll'], { input: `${token}\n`, check: false });
}
const startAgent = (name) => exec('docker', ['run', '-d', '--name', `${project}-${name}`, ...agentArgs(name), 'appguardian/agent:demo']);
const removeAgent = (name) => { agentLogs.push(exec('docker', ['logs', `${project}-${name}`], { check: false }).out); exec('docker', ['rm', '-f', `${project}-${name}`], { check: false }); };
const machine = async (token, path, body) => {
  const r = await fetch(`${origin}/api/v1/agents/${path}`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null, text };
};
const claim = (token) => machine(token, 'jobs/claim', { capacity: 1, job_types: ['diagnostic.ping'], capabilities: ['diagnostic.ping.v1'], supported_schema_versions: [1], wait_seconds: 0 });
const act = (token, lease, verb, body = {}) => machine(token, `jobs/${lease.job_id}/attempts/${lease.attempt_id}/${verb}`, { generation: lease.generation, lease_token: lease.lease_token, ...body });

function cleanup() {
  for (const name of new Set(agents)) { exec('docker', ['rm', '-f', `${project}-${name}`], { check: false }); exec('docker', ['volume', 'rm', '-f', `${project}-${name}`], { check: false }); }
  compose('down', '-v', '--remove-orphans', '-t', '2');
}

let browser;
async function main() {
  rmSync(work, { recursive: true, force: true });
  mkdirSync(work, { recursive: true });
  exec(`${root}/deploy/scripts/init-secrets.sh`, [`${work}/secrets`]);
  compose('down', '-v', '--remove-orphans', '-t', '1');
  compose('up', '-d', '--wait', '--wait-timeout', '120');
  ok(true, 'pile démarrée, migrations appliquées, services sains');
  const seed = compose('run', '--rm', '-T', '-e', `GUARDIAN_DEMO_PASSWORD=${password}`, 'horizon', 'php', 'artisan', 'db:seed', '--class=DemoSeeder', '--force').out;
  const tenant = (slug) => { const m = seed.match(new RegExp(`${slug} organization=(\\S+) pool=(\\S+)`)); return { org: m[1], pool: m[2] }; };
  const [a, b] = [tenant('alpha'), tenant('beta')];
  const ping = (t, seconds) => compose('exec', '-T', 'api', 'php', 'artisan', 'guardian:dev:ping', t.org, t.pool, `--work=${seconds}`).stdout.split('\n').pop().trim();

  for (const service of ['api', 'db', 'redis', 'horizon', 'scheduler', 'web']) {
    const routes = compose('exec', '-T', service, 'cat', '/proc/net/route').stdout;
    ok(/^\S+\s+00000000\s/m.test(routes) === (service === 'web'), `${service} : ${service === 'web' ? 'témoin, route par défaut présente' : 'aucune route de sortie'}`);
  }

  browser = await chromium.launch();
  const problems = [];
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2, locale: 'fr-FR' });
    const page = await context.newPage();
    page.on('console', (m) => { if (/Content.Security.Policy|Uncaught/i.test(m.text())) problems.push(m.text()); });
    page.on('pageerror', (e) => problems.push(String(e)));
    page.on('request', (r) => { if (!r.url().startsWith(origin) && !/^(data|blob):/.test(r.url())) problems.push(`requête externe ${r.url()}`); });
    return page;
  };
  const login = async (page, email) => {
    await page.goto(`${origin}/login`);
    await page.getByLabel('Adresse e-mail').fill(email);
    await page.getByLabel('Mot de passe').fill(password);
    await page.getByRole('button', { name: 'Se connecter' }).click();
    await page.getByRole('heading', { name: 'Synthèse' }).waitFor();
  };
  const call = (page, method, path, body) => page.evaluate(async ([method, path, body]) => {
    const xsrf = decodeURIComponent(document.cookie.match(/XSRF-TOKEN=([^;]*)/)?.[1] ?? '');
    const r = await fetch(`/api/v1${path}`, { method, headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-XSRF-TOKEN': xsrf }, body: body && JSON.stringify(body) });
    const text = await r.text();
    return { status: r.status, body: text ? JSON.parse(text) : null };
  }, [method, path, body]);

  const ui = await open();
  await ui.goto(`${origin}/login`);
  await ui.getByLabel('Adresse e-mail').fill('owner@alpha.example');
  await ui.getByLabel('Mot de passe').fill('mauvais mot de passe');
  await ui.getByRole('button', { name: 'Se connecter' }).click();
  await ui.getByText('Adresse e-mail ou mot de passe incorrect.').waitFor();
  ok(true, 'connexion refusée avec un mauvais mot de passe');
  await login(ui, 'owner@alpha.example');
  await ui.getByText('Conformité : non évaluée').waitFor();
  ok(true, 'connexion, synthèse sans affirmation de conformité');
  await ui.screenshot({ path: `${work}/1-synthese.png` });

  const tokenFromUi = async () => {
    await ui.goto(`${origin}/o/${a.org}/agents`);
    await ui.getByRole('button', { name: 'Enregistrer un agent' }).click();
    return (await ui.getByTestId('enrollment-token').textContent()).trim();
  };
  const first = await tokenFromUi();
  ok(enrollAgent('agent-1', first).status === 0, 'agent-1 enregistré avec le jeton affiché par l\'interface');
  const reuse = enrollAgent('agent-x', first);
  ok(reuse.status !== 0 && reuse.out.includes('ENROLLMENT_INVALID'), 'jeton déjà utilisé refusé');
  startAgent('agent-1');
  const job = async (id) => (await call(ui, 'GET', `/orgs/${a.org}/jobs/${id}`)).body.data;
  const status = (id, wanted, seconds) => until(`mission ${wanted}`, async () => { const j = await job(id); return j.status === wanted && j; }, seconds);

  const a1 = ping(a, 1);
  await status(a1, 'succeeded');
  ok(true, 'A1 : claim, heartbeat, start, complete par agent-1');

  const a2 = ping(a, 8);
  await status(a2, 'running');
  await ui.goto(`${origin}/o/${a.org}/jobs/${a2}`);
  exec('docker', ['kill', '-s', 'KILL', `${project}-agent-1`]);
  ok(enrollAgent('agent-2', await tokenFromUi()).status === 0, 'agent-1 tué par SIGKILL pendant A2, agent-2 enregistré');
  startAgent('agent-2');
  await ui.goto(`${origin}/o/${a.org}/jobs/${a2}`);
  const recovered = await status(a2, 'succeeded', 75);
  // L'attente longue de l'agent mort vit encore jusqu'à 25 s côté serveur et peut reprendre la mission : elle la perd aussitôt, sans l'exécuter.
  const [winner, ...lostAttempts] = recovered.attempts;
  ok(winner.agent_name === 'agent-2' && winner.generation === recovered.attempts.length && lostAttempts.length >= 1
    && lostAttempts.every((x) => x.agent_name === 'agent-1' && x.status === 'expired' && x.error_code === 'WORKER_LOST') && lostAttempts.filter((x) => x.started_at).length === 1,
    `A2 reprise par agent-2 en génération ${winner.generation} ; agent-1 ne l'a démarrée qu'une fois`);
  await ui.getByTestId('job-status').getByText('Réussie').waitFor({ timeout: 20_000 });
  await ui.getByText('Agent perdu').first().waitFor();
  ok(true, 'l\'interface affiche les deux tentatives sans rechargement');
  await ui.screenshot({ path: `${work}/2-reprise.png` });

  const stopped = Date.now();
  exec('docker', ['stop', '-t', '20', `${project}-agent-2`]);
  ok(exec('docker', ['inspect', '-f', '{{.State.ExitCode}}', `${project}-agent-2`]).stdout === '0' && Date.now() - stopped < 10_000, 'agent-2 s\'arrête proprement sur SIGTERM');

  // Ancien agent simulé par ce script : il garde son bail et répond trop tard.
  const beta = await open();
  await login(beta, 'owner@beta.example');
  const enrolled = async (page, t, name) => (await machine('x', 'enroll', { enrollment_token: (await call(page, 'POST', `/orgs/${t.org}/pools/${t.pool}/enrollment-tokens`, {})).body.data.token, name, protocol_version: 1, version: 'e2e', capabilities: ['diagnostic.ping.v1'] })).body.token;
  const [old, fresh, foreign] = [await enrolled(ui, a, 'ancien'), await enrolled(ui, a, 'nouveau'), await enrolled(beta, b, 'tenant-b')];
  // Un agent compromis ouvre 80 attentes longues : le reste de l'installation doit rester disponible.
  const flood = Array.from({ length: 80 }, () => machine(old, 'jobs/claim', { capacity: 1, job_types: ['diagnostic.ping'], capabilities: ['diagnostic.ping.v1'], supported_schema_versions: [1], wait_seconds: 6 }).catch(() => ({ status: 429 })));
  await sleep(1500);
  const asked = Date.now();
  const others = await Promise.all([call(ui, 'GET', `/orgs/${a.org}/overview`), call(beta, 'GET', `/orgs/${b.org}/overview`), claim(foreign)]);
  ok(others[0].status === 200 && others[1].status === 200 && others[2].status === 204 && Date.now() - asked < 2000, `80 attentes longues d'un seul agent : interface et autre tenant répondent en ${Date.now() - asked} ms`);
  ok((await Promise.all(flood)).filter((r) => r.status === 429).length >= 60, 'demandes excédentaires de cet agent refusées (429)');

  // Un agent coupé pendant son attente longue ne doit pas retenir la mission créée ensuite.
  const cut = new AbortController();
  const orphaned = Date.now();
  const orphan = fetch(`${origin}/api/v1/agents/jobs/claim`, { method: 'POST', signal: cut.signal, headers: { Authorization: `Bearer ${old}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ capacity: 1, job_types: ['diagnostic.ping'], capabilities: ['diagnostic.ping.v1'], supported_schema_versions: [1], wait_seconds: 20 }) }).catch(() => null);
  await sleep(1000);
  cut.abort();
  await orphan;
  const a0 = ping(a, 0);
  await until('attente fantôme servie puis mission rendue', async () => (await job(a0)).status === 'retry_wait', 10);
  const requeued = await until('mission reprise', async () => (await claim(fresh)).body, 25);
  await act(fresh, requeued, 'start');
  await act(fresh, requeued, 'complete', { result: { schema_version: 1, nonce: requeued.parameters.nonce }, artifact_ids: [] });
  // L'attente d'agent-2, arrêté moins de 25 s plus tôt, peut aussi avoir pris la mission : aucune de ces tentatives n'a démarré.
  const ghosts = await job(a0);
  ok(ghosts.status === 'succeeded' && ghosts.attempts.length === requeued.generation && ghosts.attempts.slice(1).every((x) => x.started_at === null && x.status === 'expired'), `agent coupé pendant son attente : mission exécutée par un autre (génération ${requeued.generation})`);

  // Deux attentes fantômes ont pu rester ouvertes et une seule a servi ci-dessus : l'autre prendrait la mission suivante à la place du client voulu.
  await sleep(Math.max(0, stopped + 27_000 - Date.now(), orphaned + 22_000 - Date.now()));
  const a3 = ping(a, 0);
  ok((await claim(foreign)).status === 204, 'l\'agent du tenant B ne reçoit pas la mission de A');
  const lost = (await claim(old)).body;
  await act(old, lost, 'start');
  const done = (lease) => ({ result: { schema_version: 1, nonce: lease.parameters.nonce }, artifact_ids: [] });
  ok((await act(foreign, lost, 'complete', done(lost))).status === 404, 'retour de l\'agent du tenant B refusé (404)');
  const current = await until('génération 2', async () => (await claim(fresh)).body, 40);
  await act(fresh, current, 'start');
  const late = await act(old, lost, 'complete', done(lost));
  ok(current.generation === 2 && late.status === 409 && late.body.code === 'LEASE_LOST', 'retour tardif de l\'ancien agent refusé (409 LEASE_LOST)');
  const receipt = await act(fresh, current, 'complete', done(current));
  const again = await act(fresh, current, 'complete', done(current));
  ok(receipt.status === 200 && receipt.text === again.text, 'complete répété : reçu identique');
  ok((await call(beta, 'GET', `/orgs/${a.org}/jobs/${a3}`)).status === 404 && (await call(beta, 'GET', `/orgs/${b.org}/jobs/${a3}`)).status === 404, 'l\'utilisateur de B ne voit pas la mission de A (404)');

  exec('docker', ['start', `${project}-agent-2`]);
  compose('kill', 'redis');
  const a4 = ping(a, 1);
  await until('mission sans Redis', () => compose('exec', '-T', 'db', 'psql', '-U', 'guardian_bootstrap', '-d', 'guardian', '-tAc', `SELECT status FROM jobs WHERE id = '${a4}'`).stdout === 'succeeded');
  const unpublished = () => Number(compose('exec', '-T', 'db', 'psql', '-U', 'guardian_bootstrap', '-d', 'guardian', '-tAc', 'SELECT count(*) FROM outbox_events WHERE published_at IS NULL').stdout);
  ok(unpublished() > 0, 'Redis tué : la mission aboutit, l\'effet attend dans l\'outbox');
  compose('start', 'redis');
  await until('outbox vidée', () => unpublished() === 0, 60);
  const effects = compose('exec', '-T', 'db', 'psql', '-U', 'guardian_bootstrap', '-d', 'guardian', '-tAc', "SELECT max(n) || ' ' || count(*) FROM (SELECT count(*) AS n FROM audit_logs WHERE action = 'job.succeeded.published' GROUP BY resource_id) t").stdout;
  ok(effects === '1 5', 'Redis revenu : chaque effet publié exactement une fois');

  const a5 = ping(a, 120);
  await status(a5, 'running');
  const viewer = await open();
  await login(viewer, 'viewer@alpha.example');
  await viewer.goto(`${origin}/o/${a.org}/jobs/${a5}`);
  await viewer.getByTestId('attempts').waitFor();
  ok(await viewer.getByRole('button', { name: 'Annuler la mission' }).count() === 0 && (await call(viewer, 'POST', `/orgs/${a.org}/jobs/${a5}/cancel`, { reason: 'test' })).status === 403, 'le lecteur ne peut pas annuler (403)');
  await ui.goto(`${origin}/o/${a.org}/jobs/${a5}`);
  await ui.getByRole('button', { name: 'Annuler la mission' }).click();
  await ui.getByLabel('Motif').fill('mauvaise cible');
  await ui.getByRole('button', { name: 'Confirmer' }).click();
  await ui.getByTestId('job-status').getByText('Annulée').waitFor({ timeout: 20_000 });
  const cancelled = await job(a5);
  ok(cancelled.attempts.length === 1 && cancelled.attempts[0].status === 'cancelled', 'annulation depuis l\'interface : l\'agent s\'arrête, aucune réattribution');

  await ui.goto(`${origin}/o/${a.org}/agents`);
  await ui.getByRole('row', { name: /agent-2/ }).getByRole('button', { name: 'Révoquer' }).click();
  await ui.getByLabel('Motif').fill('fin de démonstration');
  await ui.getByRole('dialog').getByRole('button', { name: 'Révoquer' }).click();
  ok(await until('arrêt après révocation', () => exec('docker', ['inspect', '-f', '{{.State.Status}} {{.State.ExitCode}}', `${project}-agent-2`]).stdout === 'exited 77', 45), 'agent révoqué : arrêt immédiat, code 77');
  await ui.getByRole('row', { name: /agent-2/ }).getByText('Révoqué').waitFor();
  await ui.getByRole('dialog').waitFor({ state: 'detached' });
  await ui.screenshot({ path: `${work}/3-agents.png` });

  for (const name of ['agent-1', 'agent-2']) removeAgent(name);
  const logs = compose('logs', '--no-color').out + agentLogs.join('');
  ok(logs.length > 1000 && !/(agt|enr|lse)_[A-Za-z0-9_-]{20}/.test(logs) && !logs.includes(password), 'aucun jeton ni mot de passe dans les journaux');
  ok(problems.length === 0, `aucune violation CSP, erreur JavaScript ni requête externe ${problems.join(' | ')}`);
  console.log(`${checks} contrôles réussis en ${((Date.now() - started) / 1000).toFixed(0)} s. Captures : .cache/e2e/`);
}

try {
  await main();
} catch (error) {
  console.error(error.message);
  console.error(compose('logs', '--no-color', '--tail', '25').out.slice(-6000));
  for (const name of new Set(agents)) console.error(name, exec('docker', ['logs', '--tail', '15', `${project}-${name}`], { check: false }).out);
  process.exitCode = 1;
} finally {
  await browser?.close();
  if (!process.argv.includes('--keep')) cleanup();
}
