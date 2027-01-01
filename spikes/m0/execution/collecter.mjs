// Mode délégué : récupère la preuve d'un job avec un jeton de LECTURE, et vérifie qui l'a produite avant de la confier au juge commun.
// collecter.mjs <projet> <commit attendu> <demande.json> <dossier>
import { createPublicKey, verify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync } from 'node:fs';
const [project, commit, requestFile, out] = process.argv.slice(2); const request = JSON.parse(readFileSync(requestFile));
const url = process.env.GITLAB_URL, token = readFileSync(`${process.env.W}/lecture.token`, 'utf8').trim();
const curl = (path, ...a) => execFileSync('curl', ['-fsSL', '--noproxy', '*', '--cacert', process.env.GITLAB_CA, '-H', `PRIVATE-TOKEN: ${token}`, ...a, url + path], { maxBuffer: 1e8 });
const json = (path) => JSON.parse(curl(path));
const stop = (why) => { console.log('REFUSÉ :', why); process.exit(1); };
const pipeline = json(`/api/v4/projects/${project}/pipelines?sha=${commit}`)[0] ?? stop('aucun pipeline pour ce commit');
const job = json(`/api/v4/projects/${project}/pipelines/${pipeline.id}/jobs`).find((j) => j.name === 'parcours') ?? stop('job absent');
if (job.status !== 'success') stop(`job ${job.status}`);
mkdirSync(out, { recursive: true }); const tmp = mkdtempSync('/tmp/m0-'); curl(`/api/v4/projects/${project}/jobs/${job.id}/artifacts`, '-o', `${tmp}/a.zip`);
const file = (n) => execFileSync('unzip', ['-p', `${tmp}/a.zip`, `preuves/${n}`]);
// Identité du job, signée par GitLab : un autre projet, commit ou job ne peut pas la fabriquer.
const jwt = (process.env.JWT ? readFileSync(process.env.JWT) : file('identite.jwt')).toString(); const [h, p, s] = jwt.split('.');
const head = JSON.parse(Buffer.from(h, 'base64url')), claims = JSON.parse(Buffer.from(p, 'base64url'));
const key = json('/oauth/discovery/keys').keys.find((k) => k.kid === head.kid) ?? stop('clé inconnue');
if (head.alg !== 'RS256' || !verify('RSA-SHA256', Buffer.from(`${h}.${p}`), createPublicKey({ key, format: 'jwk' }), Buffer.from(s, 'base64url'))) stop('signature invalide');
const want = { iss: url, aud: 'https://guardian.example', project_id: String(project), sha: commit, job_id: String(job.id) };
for (const [k, v] of Object.entries(want)) if (claims[k] !== v) stop(`${k} = ${claims[k]}, attendu ${v}`);
for (const n of ['base', 'candidat']) {
  let e; try { e = JSON.parse(file(`${n}.json`)); } catch { continue; }
  writeFileSync(`${out}/${n}.json`, JSON.stringify({ ...e, demande: request.id, executeur: { mode: 'délégué', niveau: 'attesté par la CI du client', pipeline: pipeline.id, job: job.id, runner: claims.runner_environment } }, null, 1));
}
console.log(`preuve acceptée : pipeline ${pipeline.id}, job ${job.id}, commit ${commit.slice(0, 10)}`);
