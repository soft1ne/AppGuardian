// Mise à jour réelle d'une installation AppGuardian vers Pereniq (ADR-045), données et agent conservés.
// Demande les images de démonstration des deux noms et une copie de travail du dernier commit AppGuardian :
//   node rename.mjs DOSSIER
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url)).replace(/\/$/, '');
const old = process.argv[2];
const work = mkdtempSync(`${tmpdir()}/rename-`);
const origin = 'http://127.0.0.1:18082';
const password = `SYNTHETIC-${crypto.randomUUID()}`;
const versions = Object.fromEntries(readFileSync(`${root}/versions.lock`, 'utf8').split('\n').filter((l) => /^[A-Z]/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
// Seuls des réglages écrits sous l'ancien nom, avant comme après.
const env = { ...process.env, ...versions, GUARDIAN_BIND: '127.0.0.1:18082', GUARDIAN_URL: origin, GUARDIAN_SECRETS_DIR: `${work}/secrets`, GUARDIAN_INSTALLATION: 'rename', GUARDIAN_LEASE_SECONDS: '17', GUARDIAN_RETRY_DELAYS: '1,1', GUARDIAN_RETRY_JITTER: '0' };
const exec = (cmd, args, { input, check = true, extra = {}, cwd = root } = {}) => {
  const r = spawnSync(cmd, args, { env: { ...env, ...extra }, input, cwd, encoding: 'utf8', maxBuffer: 64 << 20 });
  if (check && r.status !== 0) throw new Error(`${cmd} ${args.slice(0, 8).join(' ')} → ${r.status}\n${r.stdout}${r.stderr}`);
  return { status: r.status, out: r.stdout + r.stderr, stdout: r.stdout.trim() };
};
const compose = (dir, args, o) => exec('docker', ['compose', '-p', 'guardian', '-f', `${dir}/deploy/compose.yaml`, '-f', `${dir}/deploy/compose.dev.yaml`, ...args], o);
let checks = 0;
const ok = (condition, label) => { if (!condition) throw new Error(`ÉCHEC : ${label}`); checks++; console.log(`OK ${label}`); };
const until = async (label, probe, seconds = 40) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await new Promise((r) => setTimeout(r, 400))) { const v = await probe(); if (v) return v; }
  throw new Error(`ÉCHEC (délai) : ${label}`);
};
const session = async () => {
  const jar = {};
  const call = async (method, path, body, headers = {}) => {
    const r = await fetch(`${origin}/api/v1${path}`, { method, headers: { Accept: 'application/json', 'Content-Type': 'application/json', Cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; '), 'X-XSRF-TOKEN': decodeURIComponent(jar['XSRF-TOKEN'] ?? ''), ...headers }, body: body && JSON.stringify(body) });
    for (const c of r.headers.getSetCookie()) { const [pair] = c.split(';'); jar[pair.slice(0, pair.indexOf('='))] = pair.slice(pair.indexOf('=') + 1); }
    const text = await r.text();
    return { status: r.status, body: text ? JSON.parse(text) : null };
  };
  await call('GET', '/auth/csrf');
  const r = await call('POST', '/auth/login', { email: 'owner@alpha.example', password });
  if (r.status !== 200) throw new Error(`connexion ${r.status}`);
  return { call, jar };
};
const sql = (q) => compose(root, ['exec', '-T', 'db', 'psql', '-qtAX', '-U', 'guardian_bootstrap', '-d', 'guardian'], { input: q }).stdout;
const agent = (image, folder) => ['--network', 'guardian_edge', '--read-only', '--cap-drop', 'ALL', '-v', `${work}/agent.yaml:/etc/${folder}/agent.yaml:ro`, '-v', `guardian-agent_state:/var/lib/${folder}-agent`, image];
const clean = () => {
  exec('docker', ['rm', '-f', 'rename-agent'], { check: false });
  compose(root, ['down', '-v', '--remove-orphans', '-t', '2'], { check: false });
  exec('docker', ['volume', 'rm', '-f', 'guardian-agent_state'], { check: false });
};

if (exec('docker', ['volume', 'inspect', 'guardian_db'], { check: false }).status === 0) throw new Error('une installation « guardian » existe déjà sur cette machine : essai refusé');
try {
  exec(`${old}/deploy/scripts/init-secrets.sh`, [`${work}/secrets`]);
  compose(old, ['up', '-d', '--wait', '--wait-timeout', '120']);
  const seed = compose(old, ['run', '--rm', '-T', '-e', `GUARDIAN_DEMO_PASSWORD=${password}`, 'horizon', 'php', 'artisan', 'db:seed', '--class=DemoSeeder', '--force']).out;
  const [, org, pool] = seed.match(/alpha organization=(\S+) pool=(\S+)/);
  let s = await session();
  ok('guardian_session' in s.jar && exec('docker', ['inspect', '-f', '{{.Config.Image}}', 'guardian-api-1']).stdout === 'appguardian/server:demo', 'installation AppGuardian en service');
  const enrollment = await s.call('POST', `/orgs/${org}/pools/${pool}/enrollment-tokens`, {}, { 'Idempotency-Key': crypto.randomUUID() });
  const token = enrollment.body?.data?.enrollment_token ?? enrollment.body?.data?.token;
  if (!token) throw new Error(`jeton d'enrôlement : ${enrollment.status}`);
  writeFileSync(`${work}/agent.yaml`, 'server_url: http://web:8080\nallow_insecure_http: true\nagent_name: ancien\ntoken_file: /var/lib/guardian-agent/token\nwork_dir: /var/lib/guardian-agent/work\nsecurity:\n  allowed_job_types: [diagnostic.ping]\n');
  chmodSync(`${work}/agent.yaml`, 0o644);
  exec('docker', ['run', '--rm', '-i', ...agent('appguardian/agent:demo', 'guardian'), 'enroll'], { input: `${token}\n` });
  exec('docker', ['run', '-d', '--name', 'rename-agent', ...agent('appguardian/agent:demo', 'guardian')]);
  const ping = (dir, command) => compose(dir, ['exec', '-T', 'api', 'php', 'artisan', command, org, pool, '--work=0']).stdout.split('\n').pop().trim();
  const done = (id, seconds) => until(`mission ${id}`, () => sql(`SELECT status FROM jobs WHERE id = '${id}'`) === 'succeeded', seconds);
  const first = ping(old, 'guardian:dev:ping');
  await done(first);
  ok(true, 'agent AppGuardian enrôlé, mission exécutée');
  const count = () => sql('SELECT (SELECT count(*) FROM applications), (SELECT count(*) FROM jobs), (SELECT count(*) FROM audit_logs), (SELECT max(id) FROM migrations)');
  const before = count();

  // --- mise à jour
  const guard = exec('deploy/scripts/former-project.sh', [], { check: false, extra: { COMPOSE_PROJECT_NAME: '' } });
  ok(guard.status === 1 && guard.out.includes('COMPOSE_PROJECT_NAME=guardian'), 'sans le nom de projet, « make up » refuse de créer une base vide');
  ok(exec('deploy/scripts/former-project.sh', [], { check: false, extra: { COMPOSE_PROJECT_NAME: 'guardian' } }).status === 0, 'avec le nom de projet, il laisse passer');
  compose(root, ['up', '-d', '--wait', '--wait-timeout', '120']);
  ok(exec('docker', ['inspect', '-f', '{{.Config.Image}}', 'guardian-api-1']).stdout === 'pereniq/server:demo' && sql("SELECT 1 FROM jobs WHERE id = '" + first + "'") === '1', 'serveur Pereniq démarré sur les mêmes données');
  ok(count().split('|')[0] === before.split('|')[0] && count().split('|')[3] === before.split('|')[3], 'mêmes applications, aucune migration à rejouer');
  s = await session();
  ok('pereniq_session' in s.jar && (await s.call('GET', `/orgs/${org}/applications`)).body.data.length > 0, 'même compte, même mot de passe, mêmes applications');
  ok(compose(root, ['exec', '-T', 'api', 'php', '-r', 'require "/app/vendor/autoload.php"; $a = require "/app/bootstrap/app.php"; $a->make(Illuminate\\Contracts\\Console\\Kernel::class)->bootstrap(); echo config("pereniq.jobs.lease_seconds"), " ", config("pereniq.retention.report_days");'], {}).stdout === '17 30', 'réglage GUARDIAN_LEASE_SECONDS de l\'hôte appliqué');
  ok(compose(root, ['exec', '-T', '-e', 'GUARDIAN_REPORT_DAYS=45', 'api', 'php', '-r', 'require "/app/vendor/autoload.php"; $a = require "/app/bootstrap/app.php"; $a->make(Illuminate\\Contracts\\Console\\Kernel::class)->bootstrap(); echo config("pereniq.retention.report_days");']).stdout === '45', 'réglage GUARDIAN_REPORT_DAYS du conteneur appliqué');
  await done(ping(root, 'guardian:dev:ping'));
  ok(true, 'ancien agent encore accepté par le nouveau serveur ; ancienne commande artisan acceptée');
  ok(compose(root, ['exec', '-T', 'api', 'tar', '-c', '-C', '/var/lib/guardian/artifacts', '.'], { check: false }).status === 0, 'ancien chemin de sauvegarde des artefacts valide');
  exec('docker', ['stop', '-t', '45', 'rename-agent']);
  exec('docker', ['rm', 'rename-agent']);
  exec('docker', ['run', '-d', '--name', 'rename-agent', ...agent('pereniq/agent:demo', 'pereniq')]);
  const last = ping(root, 'pereniq:dev:ping');
  // L'attente longue de l'agent arrêté peut encore prendre la mission : elle est alors reprise après son bail.
  await done(last, 110);
  console.log(`tentatives : ${sql(`SELECT string_agg(status || ' ' || coalesce(error_code, ''), ', ' ORDER BY generation) FROM job_attempts WHERE job_id = '${last}'`)}`);
  ok(sql(`SELECT count(*) FROM agents`) === '1', 'nouvel agent : même agent.yaml, même jeton, aucun réenregistrement');
  console.log(`${checks} contrôles réussis`);
} catch (e) {
  console.log(exec('docker', ['logs', '--tail', '5', 'rename-agent'], { check: false }).out);
  throw e;
} finally {
  clean();
  rmSync(work, { recursive: true, force: true });
}
