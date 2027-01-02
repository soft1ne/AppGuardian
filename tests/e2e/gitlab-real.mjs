// Vrai GitLab jetable, même interface que gitlab.mjs. Dossier attendu : root.token, ca.pem et lab/lab.json (tests/gitlab/README.md).
// Le jeton root ne sert qu'à jouer la personne qui écrit du code et fusionne. AppGuardian ne reçoit que deux jetons de projet, lecture et publication.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { request } from 'node:https';

export function realGitLab(dir) {
  const { url, container } = JSON.parse(readFileSync(`${dir}/demo.json`, 'utf8'));
  const { hostname: host, port } = new URL(url);
  const ca = readFileSync(`${dir}/ca.pem`);
  const root = readFileSync(`${dir}/root.token`, 'utf8').trim();
  const api = (method, path, body) => new Promise((resolve, reject) => {
    const q = request(`${url}/api/v4${path}`, { method, ca, headers: { 'Private-Token': root, 'Content-Type': 'application/json' } }, (r) => {
      let text = '';
      r.on('data', (d) => { text += d; }).on('end', () => (r.statusCode < 300 ? resolve(text ? JSON.parse(text) : null) : reject(new Error(`GitLab ${method} ${path} → ${r.statusCode} ${text.slice(0, 300)}`))));
    });
    q.on('error', reject);
    q.end(body && JSON.stringify(body));
  });
  const docker = (...args) => spawnSync('docker', args, { encoding: 'utf8' });
  const projects = new Map();
  let network;
  const commit = async (id, path, files) => {
    let p = projects.get(id);
    if (!p) {
      const group = await api('POST', '/groups', { name: `Demo ${Date.now()}`, path: `demo-${Date.now()}`, visibility: 'private' });
      const made = await api('POST', '/projects', { name: path.split('/')[1], namespace_id: group.id, visibility: 'private', default_branch: 'main' });
      p = { id: made.id, path: made.path_with_namespace, files: new Set() };
      projects.set(id, p);
    }
    const actions = Object.entries(files).map(([file_path, content]) => ({ action: content === null ? 'delete' : p.files.has(file_path) ? 'update' : 'create', file_path, ...(content === null ? {} : { content }) }));
    Object.keys(files).forEach((f) => p.files.add(f));
    return (await api('POST', `/projects/${p.id}/repository/commits`, { branch: 'main', commit_message: 'SYNTHETIC', actions })).id;
  };
  const inspect = async (id) => {
    const p = projects.get(id);
    const requests = await api('GET', `/projects/${p.id}/merge_requests?state=all&order_by=created_at&sort=asc`);
    // Par Git et non par l'API : la liste de branches de GitLab peut avoir quelques secondes de retard.
    const r = spawnSync('git', ['-c', `http.sslCAInfo=${dir}/ca.pem`, 'ls-remote', '--heads', `https://oauth2:${root}@${host}:${port}/${p.path}.git`], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: '/nonexistent', GIT_TERMINAL_PROMPT: '0', no_proxy: '*' } });
    if (r.status !== 0) throw new Error('lecture des références impossible');
    return { refs: Object.fromEntries(r.stdout.trim().split('\n').map((l) => l.split('\t').reverse())), requests };
  };
  return {
    host, port: Number(port), ca: `${dir}/ca.pem`, name: `vrai GitLab`, seen: null, commit, inspect,
    key: (id) => String(projects.get(id).id),
    path: (id) => projects.get(id).path,
    /** Adresse du vrai GitLab sur le réseau des agents : aucune sortie vers Internet n'est nécessaire. */
    attach: (name) => { network = name; docker('network', 'connect', name, container); return docker('inspect', '-f', `{{(index .NetworkSettings.Networks "${name}").IPAddress}}`, container).stdout.trim(); },
    tokens: async () => {
      const [p] = projects.values();
      const make = async (name, access_level, scopes) => (await api('POST', `/projects/${p.id}/access_tokens`, { name, access_level, scopes, expires_at: new Date(Date.now() + 5 * 864e5).toISOString().slice(0, 10) })).token;
      return { read: await make('agent', 20, ['read_api', 'read_repository']), write: await make('publicateur', 30, ['read_api', 'write_repository']) };
    },
    changed: async (id, from, to) => (await api('GET', `/projects/${projects.get(id).id}/repository/compare?from=${from}&to=${to}`)).diffs.map((d) => d.new_path),
    /** Ce que ferait une personne : retirer le brouillon, puis fusionner. */
    merge: async (id, number) => {
      const at = `/projects/${projects.get(id).id}/merge_requests/${number}`;
      const { title } = await api('GET', at);
      await api('PUT', at, { title: title.replace(/^Draft: /, '') });
      for (let i = 0; ; i++) {
        try { return (await api('PUT', `${at}/merge`, {})).merge_commit_sha; } catch (e) { if (i > 20) throw e; await new Promise((r) => { setTimeout(r, 1000); }); } // GitLab calcule d'abord si la fusion est possible
      }
    },
    close: () => { if (network) docker('network', 'disconnect', '-f', network, container); },
  };
}
