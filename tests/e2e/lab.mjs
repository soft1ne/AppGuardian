// Banc commun aux démonstrations lancées par scripts/demo-scan.sh. Données SYNTHETIC.
// Réels : navigateur, serveur, agents en conteneur, Git sur TLS, gVisor, Trivy, Syft, Gitleaks. Simulée : l'API GitLab (gitlab.mjs).
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { basename, resolve } from 'node:path';
import { chromium } from 'playwright';
import { startGitLab } from './gitlab.mjs';
import { realGitLab } from './gitlab-real.mjs';
import { startRelay } from './smtp.mjs';

export const root = resolve(import.meta.dirname, '../..');
// Chaque démonstration a son projet, ses ports et son dossier : elles peuvent tourner en même temps.
export const name = basename(process.argv[1], '.mjs');
export const port = { scan: 18084, maintenance: 18086, remediation: 18088 }[name];
const simulatedPort = { scan: 18443, maintenance: 18445, remediation: 18447 }[name];
export const work = `${root}/.cache/${name}`;
export const demo = process.env.GUARDIAN_DEMO_DIR;
export const origin = `http://127.0.0.1:${port}`;
export const project = `guardian-${name}`;
export const password = `SYNTHETIC-${crypto.randomUUID()}`;
export const hex = () => crypto.randomUUID().replaceAll('-', '');
// Canaris assemblés à l'exécution : aucune valeur ressemblant à un secret dans le dépôt.
export const canary = `glpat-${hex().slice(0, 20)}`;
// GUARDIAN_DEMO_GITLAB=dossier : la démonstration des corrections passe par un vrai GitLab jetable (tests/gitlab/README.md).
const real = name === 'remediation' && process.env.GUARDIAN_DEMO_GITLAB ? realGitLab(process.env.GUARDIAN_DEMO_GITLAB) : null;
export let gitToken = `SYNTHETIC-lecture-${hex()}`;
export let writeToken = `SYNTHETIC-ecriture-${hex()}`;
export const gitHost = real?.host ?? 'gitlab.synthetic.test';
export const gitPort = real?.port ?? simulatedPort;
let gitAddress;
export const versions = Object.fromEntries(readFileSync(`${root}/versions.lock`, 'utf8').split('\n').filter((l) => /^[A-Z]/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
export const env = { ...process.env, ...versions, GUARDIAN_BIND: `127.0.0.1:${port}`, GUARDIAN_URL: origin, GUARDIAN_SECRETS_DIR: `${work}/secrets`, GUARDIAN_INSTALLATION: name, GUARDIAN_LEASE_SECONDS: '20', GUARDIAN_RETRY_DELAYS: '1,1', GUARDIAN_RETRY_JITTER: '0', GUARDIAN_OUTBOX_REDISPATCH: '20', GUARDIAN_OBSERVE_MINUTES: '1' };
export const exec = (cmd, args, { input, check = true } = {}) => {
  const r = spawnSync(cmd, args, { env, input, encoding: 'utf8', maxBuffer: 256 << 20 });
  if (check && r.status !== 0) throw new Error(`${cmd} ${args.slice(0, 6).join(' ')} → ${r.status}\n${r.stdout}${r.stderr}`);
  return { status: r.status, out: r.stdout + r.stderr, stdout: r.stdout.trim() };
};
const overlays = [];
export const compose = (args, options) => exec('docker', ['compose', '-p', project, '-f', `${root}/deploy/compose.yaml`, '-f', `${root}/deploy/compose.dev.yaml`, ...overlays, ...args], options);
export const sql = (query) => compose(['exec', '-T', 'db', 'psql', '-qtAX', '-v', 'ON_ERROR_STOP=1', '-U', 'guardian_bootstrap', '-d', 'guardian'], { input: query }).stdout;
export const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
export const started = Date.now();
export let checks = 0;
export const ok = (condition, label) => {
  if (!condition) throw new Error(`ÉCHEC : ${label}`);
  checks++;
  console.log(`[${((Date.now() - started) / 1000).toFixed(0).padStart(3)} s] OK ${label}`);
};
export const until = async (label, probe, seconds = 60) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(400)) { const value = await probe(); if (value) return value; }
  throw new Error(`ÉCHEC (délai) : ${label}`);
};

// --- lanceur de scanners : service de l'hôte
export let launcher;
export let launcherLog = '';
export const socketDir = `${demo}/run`;
export async function startLauncher(database, maxAge = '8760h') {
  writeFileSync(`${demo}/sandbox.yaml`, `socket: ${socketDir}/scan.sock\nagent_uid: 10001\nrunsc: ${process.env.GUARDIAN_DEMO_RUNSC}\ntools_dir: ${demo}/tools\ntrivy_db_dir: ${demo}/${database}\nstate_dir: ${demo}/state\nmax_db_age: ${maxAge}\nconcurrency: 2\n`, { mode: 0o600 });
  launcher = spawn(`${demo}/guardian-sandbox`, ['serve', '--config', `${demo}/sandbox.yaml`], { stdio: ['ignore', 'ignore', 'pipe'] });
  const process_ = launcher;
  launcher.stderr.on('data', (d) => { launcherLog += d; });
  await until('lanceur prêt', async () => {
    if (process_.exitCode !== null) throw new Error(`lanceur arrêté : ${launcherLog.slice(-2000)}`);
    return new Promise((r) => { const s = connect(`${socketDir}/scan.sock`, () => { s.destroy(); r(true); }); s.on('error', () => r(false)); });
  }, 60);
}
export async function stopLauncher() {
  if (!launcher || launcher.exitCode !== null) return;
  const done = new Promise((r) => launcher.once('exit', r));
  launcher.kill('SIGTERM');
  await done;
}

// --- agents
export const agents = new Set();
export const gateway = () => exec('docker', ['network', 'inspect', 'bridge', '-f', '{{(index .IPAM.Config 0).Gateway}}']).stdout;
export function configure(name, snippet, projects, extra = '', { types = ['connection.verify', 'repository.scan', 'sbom.rescan'], tail = '' } = {}) {
  const dir = `${work}/${name}`;
  mkdirSync(dir, { recursive: true });
  // Le bloc « security » copié de l'interface est complété par les seuls réglages propres à l'hôte.
  const config = snippet.replace('security:\n', `security:\n  allowed_job_types: [${types.join(', ')}]\n${extra}`).replace('projects: [groupe/projet]', `projects: [${projects}]\n    ca_file: /etc/guardian/gitlab-ca.pem`);
  writeFileSync(`${dir}/agent.yaml`, `server_url: http://web:8080\nallow_insecure_http: true\nagent_name: ${name}\ntoken_file: /var/lib/guardian-agent/token\nconcurrency: 2\nshutdown_grace: 5s\nnetwork: {offline: true}\nsandbox: {socket: /run/guardian-sandbox/scan.sock}\n${config}\n${tail}`);
  secure(dir, gitToken);
}
function secure(dir, token) {
  writeFileSync(`${dir}/gitlab_read_token`, `${token}\n`);
  copyFileSync(gitlab.ca, `${dir}/gitlab-ca.pem`);
  for (const f of ['agent.yaml', 'gitlab_read_token', 'gitlab-ca.pem']) { exec('chown', ['10001:10001', `${dir}/${f}`]); chmodSync(`${dir}/${f}`, 0o400); }
}
/** Publicateur : autre programme, autre jeton, autre configuration, autre pool. */
const publishers = new Set();
const remediation = name === 'remediation';
export function configurePublisher(name, { connection, id, targets }) {
  const dir = `${work}/${name}`;
  mkdirSync(dir, { recursive: true });
  rmSync(`${dir}/agent.yaml`, { force: true });
  publishers.add(name);
  writeFileSync(`${dir}/agent.yaml`, `server_url: http://web:8080\nallow_insecure_http: true\nagent_name: ${name}\ntoken_file: /var/lib/guardian-agent/token\nconcurrency: 1\nshutdown_grace: 5s\nsecurity:\n  allowed_job_types: [change.publish]\n  allow_repository_write: true\n  allowed_connections: [${connection}]\n  allowed_git_hosts: ["${gitHost}:${gitPort}"]\nconnections:\n  ${connection}:\n    id: ${id}\n    kind: git\n    provider: gitlab\n    host: "${gitHost}:${gitPort}"\n    ca_file: /etc/guardian/gitlab-ca.pem\n    publish_targets: [{project: ${targets}, branch: main}]\ncredentials:\n  ${connection}: /run/secrets/gitlab_read_token\n`);
  for (const f of ['gitlab_read_token', 'gitlab-ca.pem']) rmSync(`${dir}/${f}`, { force: true });
  secure(dir, writeToken);
}
const image = (name) => `appguardian/${publishers.has(name) ? 'publisher' : 'agent'}:demo`;
export const agentArgs = (name) => ['--network', `${project}_edge`, '--add-host', `${gitHost}:${gitAddress}`, '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '2g', '--pids-limit', '256',
  '-v', `${work}/${name}/agent.yaml:/etc/guardian/${publishers.has(name) ? 'publisher' : 'agent'}.yaml:ro`, '-v', `${work}/${name}/gitlab-ca.pem:/etc/guardian/gitlab-ca.pem:ro`, '-v', `${work}/${name}/gitlab_read_token:/run/secrets/gitlab_read_token:ro`, ...(publishers.has(name) ? [] : ['-v', `${socketDir}:/run/guardian-sandbox:ro`]), ...(remediation && !publishers.has(name) ? ['-v', `${demo}/resolver:/run/guardian-resolver:ro`] : []), '-v', `${project}-${name}:/var/lib/guardian-agent`];
export function enroll(name, token) {
  agents.add(name);
  exec('docker', ['run', '--rm', '-i', ...agentArgs(name), image(name), 'enroll'], { input: `${token}\n` });
}
export const start = (name) => exec('docker', ['run', '-d', '--name', `${project}-${name}`, ...agentArgs(name), image(name)]);
export const machine = async (token, path, body) => {
  const r = await fetch(`${origin}/api/v1/agents/${path}`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
};
export const act = (token, l, verb, body = {}) => machine(token, `jobs/${l.job_id}/attempts/${l.attempt_id}/${verb}`, { generation: l.generation, lease_token: l.lease_token, ...body });

// --- dépôts
export const fixture = (name) => readFileSync(`${root}/tests/fixtures/source-npm-composer/${name}`, 'utf8');
export const big = (n) => JSON.stringify({ name: 'volumineux', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'volumineux', version: '1.0.0' }, ...Object.fromEntries(Array.from({ length: n }, (_, i) => [`node_modules/synthetic-lib-${i}`, { version: `1.${i % 50}.0`, resolved: `https://registry.invalid/synthetic-lib-${i}.tgz` }])) } });
export const portail = () => ({
  'package.json': fixture('package.json'), 'package-lock.json': fixture('package-lock.json').replace('"resolved": "https://', `"resolved": "https://jeton:${canary}@`), 'composer.json': fixture('composer.json'), 'composer.lock': fixture('composer.lock'), Dockerfile: fixture('Dockerfile'),
  'src/config.py': `# SYNTHETIC\nTOKEN = "${canary}"\n`,
});

let browser;
export const problems = [];
/** Ouvre une session de navigateur ; toute violation CSP, erreur de script ou requête externe est retenue. */
export async function open(email) {
  browser ??= await chromium.launch();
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
}
export const call = (page, method, path, body) => page.evaluate(async ([method, path, body]) => {
  const xsrf = decodeURIComponent(document.cookie.match(/XSRF-TOKEN=([^;]*)/)?.[1] ?? '');
  const r = await fetch(`/api/v1${path}`, { method, headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-XSRF-TOKEN': xsrf }, body: body && JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
}, [method, path, body]);
export const all = async (page, path) => {
  const rows = [];
  for (let cursor = ''; cursor !== null;) {
    const { body } = await call(page, 'GET', `${path}${path.includes('?') ? '&' : '?'}limit=100${cursor && `&cursor=${cursor}`}`);
    rows.push(...body.data);
    cursor = body.meta.next_cursor;
  }
  return rows;
};
export const shot = async (page, name) => {
  await page.evaluate(() => window.scrollTo(0, 0)); // l'en-tête fixe se dessine sinon au milieu de la page
  return page.screenshot({ path: `${work}/captures/${name}.png`, fullPage: true });
};
export const artisan = (...args) => compose(['exec', '-T', 'api', 'php', 'artisan', ...args]);

export let gitlab;
export let relay; // messages reçus par le relais SMTP, si la démonstration en demande un
/** Serveur, base, lanceur gVisor et hôte Git ; `repositories` : [identifiant, chemin, fichiers]. */
export async function boot(repositories, database = 'trivy', { mail = false } = {}) {
  rmSync(work, { recursive: true, force: true });
  mkdirSync(`${work}/captures`, { recursive: true });
  mkdirSync(socketDir, { recursive: true, mode: 0o755 });
  exec(`${root}/deploy/scripts/init-secrets.sh`, [`${work}/secrets`]);
  compose(['down', '-v', '--remove-orphans', '-t', '1']);
  if (mail) {
    const network = `${project}-mail`;
    exec('docker', ['network', 'rm', network], { check: false });
    exec('docker', ['network', 'create', '--internal', network]);
    const address = exec('docker', ['network', 'inspect', network, '-f', '{{(index .IPAM.Config 0).Gateway}}']).stdout;
    relay = await startRelay(address, 2525);
    writeFileSync(`${work}/secrets/mail_dsn`, `smtp://${address}:2525`, { mode: 0o644 });
    Object.assign(env, { GUARDIAN_MAIL_NETWORK: network, GUARDIAN_MAIL_FROM: 'appguardian@synthetic.test' });
    overlays.push('-f', `${root}/deploy/compose.mail.yaml`);
  }
  gitlab = real ?? await startGitLab({ work: `${work}/gitlab`, host: gitHost, port: gitPort, address: gateway(), token: gitToken, writeToken });
  const commits = [];
  for (const r of repositories) commits.push(await gitlab.commit(...r));
  if (real) ({ read: gitToken, write: writeToken } = await real.tokens());
  compose(['up', '-d', '--wait', '--wait-timeout', '120']); // synchrone : jamais pendant une attente
  gitAddress = real ? real.attach(`${project}_edge`) : gateway();
  await startLauncher(database);
  const seed = compose(['run', '--rm', '-T', '-e', `GUARDIAN_DEMO_PASSWORD=${password}`, 'horizon', 'php', 'artisan', 'db:seed', '--class=DemoSeeder', '--force']).out;
  const tenant = (slug) => { const m = seed.match(new RegExp(`${slug} organization=(\\S+) pool=(\\S+)`)); return { org: m[1], pool: m[2] }; };
  ok(true, 'serveur, lanceur gVisor et hôte Git démarrés');
  return { a: tenant('alpha'), b: tenant('beta'), commits };
}
export const agentLogs = () => [...agents].map((name) => exec('docker', ['logs', `${project}-${name}`]).out).join('');
export const launcherOutput = () => launcherLog;

/** Exécute la démonstration, montre les journaux en cas d'échec et retire tout ce qu'elle a créé. */
export async function run(main) {
  try {
    await main();
    console.log(`\n${checks} contrôles réussis en ${((Date.now() - started) / 1000).toFixed(0)} s. Captures : .cache/${name}/captures/`);
  } catch (error) {
    console.error(error.stack);
    console.error(compose(['logs', '--no-color', '--tail', '15'], { check: false }).out.slice(-5000));
    for (const agent of agents) console.error(agent, exec('docker', ['logs', '--tail', '15', `${project}-${agent}`], { check: false }).out);
    console.error(launcherLog.slice(-2500));
    process.exitCode = 1;
  } finally {
    await browser?.close();
    await stopLauncher();
    gitlab?.close();
    for (const agent of agents) { exec('docker', ['rm', '-f', `${project}-${agent}`], { check: false }); exec('docker', ['volume', 'rm', '-f', `${project}-${agent}`], { check: false }); }
    compose(['down', '-v', '--remove-orphans', '-t', '2'], { check: false });
    relay?.close();
    if (relay) exec('docker', ['network', 'rm', `${project}-mail`], { check: false });
    for (const dir of [...agents, 'gitlab', 'secrets']) rmSync(`${work}/${dir}`, { recursive: true, force: true });
  }
}
