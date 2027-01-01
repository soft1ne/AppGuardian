// Répétition de sauvegarde et restauration (docs/runbooks/sauvegarde-restauration.md) : sauvegarde à chaud chiffrée, perte totale
// de l'hôte, restauration sur une installation neuve. Images de démonstration, données SYNTHETIC.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const work = `${root}/.cache/restore`;
const origin = 'http://127.0.0.1:18083';
const password = `SYNTHETIC-${crypto.randomUUID()}`;
const versions = Object.fromEntries(readFileSync(`${root}/versions.lock`, 'utf8').split('\n').filter((l) => /^[A-Z]/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const env = { ...process.env, ...versions, GUARDIAN_BIND: '127.0.0.1:18083', GUARDIAN_URL: origin, GUARDIAN_INSTALLATION: 'restore' };
const started = Date.now();
let checks = 0;
const ok = (condition, label) => {
  if (!condition) throw new Error(`ÉCHEC : ${label}`);
  checks++;
  console.log(`[${((Date.now() - started) / 1000).toFixed(0).padStart(3)} s] OK ${label}`);
};
const exec = (cmd, args, { input, check = true, encoding = 'utf8', extra = {} } = {}) => {
  const r = spawnSync(cmd, args, { env: { ...env, ...extra }, input, encoding, maxBuffer: 256 << 20 });
  if (check && r.status !== 0) throw new Error(`${cmd} ${args.slice(-4).join(' ')} → ${r.status}\n${r.stderr}`);
  return r;
};
// Deux installations distinctes : volumes et mots de passe PostgreSQL différents, même clé applicative.
const site = (name) => {
  const secrets = `${work}/secrets-${name}`;
  const compose = (args, options = {}) => exec('docker', ['compose', '-p', `guardian-restore-${name}`, '-f', `${root}/deploy/compose.yaml`, '-f', `${root}/deploy/compose.dev.yaml`, ...args], { ...options, extra: { GUARDIAN_SECRETS_DIR: secrets } });
  const psql = (sql, role = 'guardian_bootstrap') => compose(['exec', '-T', 'db', 'psql', '-qtAX', '-v', 'ON_ERROR_STOP=1', '-U', role, '-d', 'guardian'], { input: sql }).stdout.trim();
  const php = (code) => compose(['exec', '-T', 'api', 'php'], { input: `<?php require '/app/vendor/autoload.php'; $a = require '/app/bootstrap/app.php'; $a->make(Illuminate\\Contracts\\Console\\Kernel::class)->bootstrap(); ${code}` }).stdout.trim();
  return { secrets, compose, psql, php };
};
const A = site('a');
const B = site('b');
const machine = async (token, path, body, method = 'POST') => {
  const r = await fetch(`${origin}/api/v1/agents/${path}`, { method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...(body.headers ?? {}) }, body: body.raw ?? JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
};
const claimBody = { capacity: 1, job_types: ['diagnostic.ping'], capabilities: ['diagnostic.ping.v1'], supported_schema_versions: [1], wait_seconds: 0 };
const beat = { version: '1', capabilities: ['diagnostic.ping.v1'], capacity: 2, active_attempts: [] };
const act = (token, l, verb, body = {}) => machine(token, `jobs/${l.job_id}/attempts/${l.attempt_id}/${verb}`, { generation: l.generation, lease_token: l.lease_token, ...body });
const login = async (email = 'owner@alpha.example', secret = password) => {
  const jar = {};
  const call = async (path, body) => {
    const r = await fetch(`${origin}/api/v1${path}`, { method: body ? 'POST' : 'GET', headers: { Accept: 'application/json', 'Content-Type': 'application/json', Cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; '), 'X-XSRF-TOKEN': decodeURIComponent(jar['XSRF-TOKEN'] ?? '') }, body: body && JSON.stringify(body) });
    for (const c of r.headers.getSetCookie()) { const [k, ...v] = c.split(';')[0].split('='); jar[k] = v.join('='); }
    return { status: r.status, body: r.status === 204 ? null : await r.json() };
  };
  await call('/auth/csrf');
  return { call, result: await call('/auth/login', { email, password: secret }) };
};
// Empreinte du contenu de chaque table, indépendante de l'ordre physique.
const TABLES = "SELECT string_agg(format('SELECT %L, count(*), coalesce(md5(string_agg(t::text, E''\\n'' ORDER BY t::text)), '''') FROM %I t', relname, relname), ' UNION ALL ' ORDER BY relname) || ' ORDER BY 1' FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'";
const fingerprint = (s) => s.psql(s.psql(TABLES));
const PROTECTION = `SELECT relname, pg_get_userbyid(relowner), relrowsecurity, relforcerowsecurity, relacl::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1;
  SELECT polrelid::regclass::text, polname, polcmd, pg_get_expr(polqual, polrelid), pg_get_expr(polwithcheck, polrelid) FROM pg_policy ORDER BY 1, 2;
  SELECT tgrelid::regclass::text, tgname, tgenabled FROM pg_trigger WHERE NOT tgisinternal ORDER BY 1, 2;
  SELECT proname, prosecdef, proconfig::text, proacl::text FROM pg_proc WHERE pronamespace = 'public'::regnamespace ORDER BY 1;`;
const cleanup = () => { for (const s of [A, B]) s.compose(['down', '-v', '--remove-orphans', '-t', '1'], { check: false }); };

async function main() {
  rmSync(work, { recursive: true, force: true });
  mkdirSync(work, { recursive: true, mode: 0o700 });
  for (const s of [A, B]) exec(`${root}/deploy/scripts/init-secrets.sh`, [s.secrets]);
  cleanup();
  A.compose(['up', '-d', '--wait', '--wait-timeout', '120']);
  const seed = A.compose(['run', '--rm', '-T', '-e', `GUARDIAN_DEMO_PASSWORD=${password}`, 'horizon', 'php', 'artisan', 'db:seed', '--class=DemoSeeder', '--force']).stdout;
  const [, org, pool] = seed.match(/alpha organization=(\S+) pool=(\S+)/);
  const enroll = async (name) => {
    const token = A.php(`echo app(App\\Domain\\Tenancy\\TenantContext::class)->run('${org}', fn () => app(App\\Domain\\Agents\\Enrollment::class)->issueToken('${pool}', 600, null))['token'];`);
    const r = await fetch(`${origin}/api/v1/agents/enroll`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enrollment_token: token, name, protocol_version: 1, version: '1', capabilities: ['diagnostic.ping.v1'] }) });
    return r.json();
  };
  const ping = () => A.compose(['exec', '-T', 'api', 'php', 'artisan', 'guardian:dev:ping', org, pool]);
  const [good, stolen] = [await enroll('sain'), await enroll('vole')];
  ping();
  const done = (await machine(good.token, 'jobs/claim', claimBody)).body;
  await act(good.token, done, 'start');
  const content = `SYNTHETIC ${crypto.randomUUID()}`;
  const sha = createHash('sha256').update(content).digest('hex');
  const artifact = await machine(good.token, `jobs/${done.job_id}/attempts/${done.attempt_id}/artifacts/rapport.json`, { raw: content, headers: { 'Content-Type': 'application/octet-stream', 'X-Content-SHA256': sha, 'X-Content-Size': String(content.length), 'X-Lease-Generation': '1', 'X-Lease-Token': done.lease_token } }, 'PUT');
  const receipt = await act(good.token, done, 'complete', { result: { schema_version: 1, nonce: done.parameters.nonce }, artifact_ids: [artifact.body.artifact_id] });
  ping();
  const running = (await machine(good.token, 'jobs/claim', claimBody)).body;
  await act(good.token, running, 'start');
  const before = await login();
  ok(receipt.status === 200 && before.result.status === 200, 'installation A : mission terminée avec artefact, mission en cours, session ouverte');

  // --- Sauvegarde à chaud. Base d'abord, fichiers ensuite : tout artefact « ready » de la base a déjà son fichier.
  exec('openssl', ['req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '2', '-subj', '/CN=SYNTHETIC sauvegarde', '-keyout', `${work}/prive.pem`, '-out', `${work}/public.pem`]);
  // Écritures figées le temps de comparer les empreintes ; une vraie sauvegarde n'en a pas besoin.
  A.compose(['stop', '-t', '5', 'scheduler', 'horizon']);
  const expected = fingerprint(A);
  const protection = A.psql(PROTECTION);
  const seal = (name, data) => writeFileSync(`${work}/${name}.cms`, exec('openssl', ['cms', '-encrypt', '-binary', '-aes-256-gcm', '-outform', 'DER', '-recip', `${work}/public.pem`], { input: data, encoding: 'buffer' }).stdout);
  const unseal = (name, key = 'prive') => exec('openssl', ['cms', '-decrypt', '-binary', '-inform', 'DER', '-in', `${work}/${name}.cms`, '-inkey', `${work}/${key}.pem`], { encoding: 'buffer', check: false });
  seal('base', A.compose(['exec', '-T', 'db', 'pg_dump', '-Fc', '-U', 'guardian_bootstrap', 'guardian'], { encoding: 'buffer' }).stdout);
  seal('artefacts', A.compose(['exec', '-T', 'api', 'tar', '-c', '-C', '/var/lib/guardian/artifacts', '.'], { encoding: 'buffer' }).stdout);
  ok(true, 'sauvegarde chiffrée par clé publique : le serveur ne peut pas relire ses propres sauvegardes');
  exec('openssl', ['genrsa', '-out', `${work}/autre.pem`, '2048']);
  const altered = Buffer.from(readFileSync(`${work}/base.cms`)); altered[altered.length >> 1] ^= 1; writeFileSync(`${work}/altere.cms`, altered);
  ok(unseal('base', 'autre').status !== 0 && unseal('altere').status !== 0, 'mauvaise clé ou octet modifié : déchiffrement refusé');

  // --- Après la sauvegarde : révocation que la restauration va oublier, puis perte de l'hôte.
  A.php(`app(App\\Domain\\Tenancy\\TenantContext::class)->run('${org}', fn () => app(App\\Domain\\Agents\\Enrollment::class)->revoke('${stolen.agent_id}', 'SYNTHETIC'));`);
  ok((await machine(stolen.token, 'heartbeat', beat)).status === 401, 'agent volé révoqué après la sauvegarde');
  A.compose(['exec', '-T', 'api', 'php', 'artisan', 'guardian:disable-user', 'viewer@alpha.example']);
  ok((await login('viewer@alpha.example')).result.status !== 200, 'compte fermé après la sauvegarde');
  A.compose(['down', '-v', '-t', '2']);

  // --- Restauration
  const t0 = Date.now();
  copyFileSync(`${A.secrets}/app_key`, `${work}/app_key`);
  exec('install', ['-m', '0444', `${work}/app_key`, `${B.secrets}/app_key`]);
  B.compose(['up', '-d', '--wait', 'db', 'redis']);
  B.compose(['exec', '-T', 'db', 'pg_restore', '--exit-on-error', '--single-transaction', '-U', 'guardian_bootstrap', '-d', 'guardian'], { input: unseal('base').stdout, encoding: 'buffer' });
  ok(fingerprint(B) === expected, 'contenu de toutes les tables identique');
  ok(B.psql(PROTECTION) === protection && protection.includes('memberships_self'), 'propriétaires, droits, RLS, politiques, triggers et fonctions identiques');
  B.compose(['run', '--rm', '-T', '--no-deps', 'api', 'tar', '-x', '-C', '/var/lib/guardian/artifacts'], { input: unseal('artefacts').stdout, encoding: 'buffer' });
  B.compose(['up', '-d', '--wait', '--wait-timeout', '120', 'web']);
  await new Promise((r) => setTimeout(r, 500)); // les connexions vers l'installation A, fermées, quittent le pool de fetch
  ok((await machine(stolen.token, 'heartbeat', beat)).status === 200, 'DANGER démontré : sans neutralisation, l\'agent révoqué redevient valide');
  ok((await login('viewer@alpha.example')).result.status === 200, 'DANGER démontré : le compte fermé se rouvre aussi, avec son ancien mot de passe');
  B.psql("UPDATE organization_storage SET used_bytes = used_bytes + 1000"); // compteur faussé : doit être recalculé
  B.psql(readFileSync(`${root}/deploy/scripts/after-restore.sql`, 'utf8'));
  ok((await login('viewer@alpha.example')).result.status !== 200 && (await login()).result.status !== 200, 'après neutralisation : aucun compte ne peut se connecter');
  const closed = await Promise.all([stolen, good].map((x) => machine(x.token, 'heartbeat', beat)));
  ok(closed.every((r) => r.status === 503 && r.body.code === 'INSTALLATION_RESTORED'), 'après neutralisation : l\'installation refuse tout agent jusqu\'à la fin du contrôle');
  ok((await before.call('/me')).status === 401, 'les sessions d\'avant la perte sont fermées');
  B.compose(['up', '-d', '--wait', '--wait-timeout', '120']);
  const minutes = ((Date.now() - t0) / 1000).toFixed(0);

  const renewed = `SYNTHETIC-${crypto.randomUUID()}`;
  // Les commandes interactives de l'exploitant, avec les mêmes questions.
  const operator = (command, args, inputs) => B.php(`$t = new Symfony\\Component\\Console\\Tester\\CommandTester(tap(app(App\\Console\\Commands\\${command}::class))->setLaravel(app())); $t->setInputs(${JSON.stringify(inputs).replaceAll('"', "'")}); $t->execute([${args}]); echo $t->getStatusCode(), ' ', $t->getDisplay();`);
  const refused = [operator('RecoverAdminCommand', "'email' => 'viewer@alpha.example'", ['alpha', 'motif valable', renewed, renewed]), operator('RestoreCompleteCommand', '', ['ROUVRIR'])];
  ok(refused.every((r) => r.startsWith('1 ')) && (await login()).result.status !== 200, 'récupération refusée à un simple lecteur ; réouverture refusée sans propriétaire actif');
  const recovered = operator('RecoverAdminCommand', "'email' => 'owner@alpha.example'", ['alpha', 'perte de l hote', renewed, renewed]);
  operator('RecoverAdminCommand', "'email' => 'owner@beta.example'", ['beta', 'perte de l hote', renewed, renewed]);
  const after = await login('owner@alpha.example', renewed);
  ok(recovered.startsWith('0 ') && recovered.includes('owner sur alpha') && after.result.status === 200 && (await login()).result.status !== 200, 'propriétaire récupéré : droits affichés, ancien mot de passe refusé');
  ok((await login('viewer@alpha.example')).result.status !== 200, 'le compte fermé le reste');
  ok((await machine(good.token, 'heartbeat', beat)).status === 503 && operator('RestoreCompleteCommand', '', ['ROUVRIR']).startsWith('0 '), 'réouverture contrôlée, après confirmation');
  ok((await machine(stolen.token, 'heartbeat', beat)).status === 401 && (await machine(good.token, 'heartbeat', beat)).status === 401, 'après réouverture : toutes les identités machine exigent un réenrôlement');
  ok(B.psql("SELECT count(*) FROM audit_logs WHERE action IN ('installation.restored', 'user.admin_recovered', 'installation.reopened')") === '6', 'restauration, récupérations et réouverture auditées dans chaque organisation');
  ok(B.psql("SELECT bool_and(used_bytes = (SELECT coalesce(sum(size_bytes), 0) FROM artifacts a WHERE a.organization_id = s.organization_id AND a.state <> 'expired')) FROM organization_storage s") === 't', 'stockage utilisé recalculé');
  const beta = B.psql("SELECT id FROM organizations WHERE slug = 'beta'");
  ok((await after.call(`/orgs/${beta}/applications`)).status === 404 && (await after.call(`/orgs/${org}/applications`)).body.data.length > 0, 'isolation entre organisations conservée');
  ok(B.psql('SET ROLE guardian_app; SELECT count(*) FROM applications') === '0', 'rôle applicatif sans contexte : aucune ligne');
  const ready = B.psql("SELECT object_key || ' ' || sha256 FROM artifacts WHERE state = 'ready'").split('\n').map((l) => l.split(' '));
  const sums = ready.map(([key]) => B.compose(['exec', '-T', 'api', 'sha256sum', `/var/lib/guardian/artifacts/${key}`]).stdout.split(' ')[0]);
  ok(ready.length === 1 && ready.every(([, sum], i) => sums[i] === sum) && sums[0] === sha, 'chaque artefact publié existe avec la bonne empreinte');
  const status = () => B.psql(`SELECT status FROM jobs WHERE id = '${running.job_id}'`);
  for (let i = 0; i < 60 && ['leased', 'running'].includes(status()); i++) await new Promise((r) => setTimeout(r, 2000));
  ok(['retry_wait', 'pending'].includes(status()), `mission en cours lors de la sauvegarde : rendue à la file (${status()})`);
  console.log(`\n${checks} contrôles réussis en ${((Date.now() - started) / 1000).toFixed(0)} s, restauration en ${minutes} s (jeu de données minuscule : ce n'est pas un RTO).`);
}
try { await main(); } catch (e) { console.error(e.message); process.exitCode = 1; } finally { if (!process.argv.includes('--keep')) { cleanup(); rmSync(work, { recursive: true, force: true }); } }
