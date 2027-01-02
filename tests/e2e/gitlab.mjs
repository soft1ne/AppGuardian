// Hôte GitLab SYNTHETIC : API réduite à ce que l'agent utilise, vrai serveur Git (git http-backend), TLS avec sa propre AC.
// Ce n'est PAS GitLab : voir les limites du rapport de phase 3.
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:https';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const gitEnv = { PATH: process.env.PATH, HOME: '/nonexistent', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_AUTHOR_NAME: 'SYNTHETIC', GIT_AUTHOR_EMAIL: 's@example.invalid', GIT_COMMITTER_NAME: 'SYNTHETIC', GIT_COMMITTER_EMAIL: 's@example.invalid' };
const run = (cmd, args, options = {}) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 << 20, ...options });
  if (r.status !== 0) throw new Error(`${cmd} ${args[0]} → ${r.status} ${r.stderr}`);
  return r.stdout.trim();
};
const git = (dir, ...args) => run('git', ['-C', dir, ...args], { env: gitEnv });

/** writeToken : jeton du publicateur, seul à pouvoir pousser, et jamais sur main (branche protégée). */
export async function startGitLab({ work, host, port, address, token, writeToken = null }) {
  mkdirSync(work, { recursive: true });
  run('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=SYNTHETIC AC', '-addext', `subjectAltName=DNS:${host}`, '-keyout', `${work}/key.pem`, '-out', `${work}/ca.pem`]);
  const projects = new Map(); // id → { path, bare, source }
  const seen = { api: 0, git: 0, refused: 0, writes: 0 };
  const backend = `${run('git', ['--exec-path'])}/git-http-backend`;
  const find = (key) => projects.get(key) ?? [...projects.values()].find((p) => p.path === decodeURIComponent(key));

  const refs = (p) => Object.fromEntries(git(p.bare, 'for-each-ref', '--format=%(refname) %(objectname)').split('\n').map((l) => l.split(' ')));
  const api = (req, res, path, query) => {
    const json = (status, body) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
    const sent = req.headers['private-token'];
    if (sent !== token && (writeToken === null || sent !== writeToken)) { seen.refused++; return json(401, { message: '401 Unauthorized' }); }
    seen.api++;
    if (path === 'version') return json(200, { version: '18.7.0-SYNTHETIC' });
    if (path === 'personal_access_tokens/self') return json(200, { scopes: ['read_api', 'read_repository'], expires_at: '2027-06-01' });
    const [, key, branch, list] = path.match(/^projects\/([^/]+)(?:\/repository\/branches\/(.+)|\/(merge_requests))?$/) ?? [];
    const project = key && find(key);
    if (!project) return json(404, { message: '404 Not Found' });
    if (list) return json(200, project.requests.filter((r) => r.source_branch === query.get('source_branch')).reverse());
    if (branch) {
      const id = refs(project)[`refs/heads/${decodeURIComponent(branch)}`];
      return id ? json(200, { commit: { id }, protected: decodeURIComponent(branch) === 'main' }) : json(404, { message: '404 Branch Not Found' });
    }
    return json(200, { id: project.id, path_with_namespace: project.path, default_branch: 'main' });
  };
  const smart = (req, res, url) => {
    const [user, password] = Buffer.from((req.headers.authorization ?? '').replace(/^Basic /, ''), 'base64').toString().split(':');
    const push = url.pathname.endsWith('/git-receive-pack') || url.searchParams.get('service') === 'git-receive-pack';
    if (user !== 'oauth2' || (password !== writeToken && (push || password !== token))) { seen.refused++; res.writeHead(401, { 'WWW-Authenticate': 'Basic' }); return res.end(); }
    seen.git++;
    if (push) seen.writes++;
    const project = [...projects.values()].find((p) => decodeURIComponent(url.pathname).startsWith(`/${p.path}.git/`));
    const before = push && project ? refs(project) : null;
    const cgi = spawn(backend, [], { env: { ...gitEnv, GUARDIAN_HTTP: '1', GIT_PROJECT_ROOT: `${work}/bare`, GIT_HTTP_EXPORT_ALL: '1', GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'safe.directory', GIT_CONFIG_VALUE_0: '*', REQUEST_METHOD: req.method, PATH_INFO: decodeURIComponent(url.pathname), QUERY_STRING: url.search.slice(1), CONTENT_TYPE: req.headers['content-type'] ?? '', HTTP_CONTENT_ENCODING: req.headers['content-encoding'] ?? '', GIT_PROTOCOL: req.headers['git-protocol'] ?? '', REMOTE_ADDR: '127.0.0.1', ...(req.headers['content-length'] ? { CONTENT_LENGTH: req.headers['content-length'] } : {}) } });
    req.pipe(cgi.stdin).on('error', () => undefined);
    let head = Buffer.alloc(0);
    cgi.stdout.on('data', function parse(chunk) {
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf('\r\n\r\n');
      if (end < 0) return;
      cgi.stdout.off('data', parse);
      const headers = Object.fromEntries(head.subarray(0, end).toString().split('\r\n').map((l) => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()]));
      res.writeHead(Number.parseInt(headers.Status ?? '200', 10), headers);
      res.write(head.subarray(end + 4));
      cgi.stdout.pipe(res);
    });
    res.on('close', () => cgi.kill());
    // Comme GitLab : la demande naît des options de la poussée, dans la même écriture que la branche.
    if (before) cgi.on('close', () => opened(project, before));
  };
  const opened = (project, before) => {
    const made = Object.entries(refs(project)).find(([ref]) => !(ref in before));
    const options = Object.fromEntries(readFileSync(`${project.bare}/options`, { encoding: 'utf8', flag: 'a+' }).split('\n').filter(Boolean).map((l) => { const at = l.indexOf('='); return at < 0 ? [l, ''] : [l.slice(0, at), l.slice(at + 1)]; }));
    if (!made || !('merge_request.create' in options)) return;
    project.requests.push({ iid: project.requests.length + 1, state: 'opened', draft: 'merge_request.draft' in options, source_branch: made[0].slice('refs/heads/'.length), source_project_id: project.id, sha: made[1], target_branch: options['merge_request.target'], title: options['merge_request.title'], description: options['merge_request.description'], merge_commit_sha: null, squash_commit_sha: null, merged_at: null });
  };
  const server = createServer({ key: readFileSync(`${work}/key.pem`), cert: readFileSync(`${work}/ca.pem`) }, (req, res) => {
    const url = new URL(req.url, `https://${host}`);
    if (url.pathname.startsWith('/api/v4/')) api(req, res, req.url.slice('/api/v4/'.length).split('?')[0], url.searchParams); else smart(req, res, url);
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, address, resolve); });

  /** Crée ou complète un dépôt ; files : chemin → contenu, null pour supprimer. Retourne le commit. */
  const commit = (id, path, files) => {
    const source = `${work}/source/${id}`;
    const bare = `${work}/bare/${path}.git`;
    if (!projects.has(id)) {
      mkdirSync(source, { recursive: true });
      mkdirSync(dirname(bare), { recursive: true });
      git(source, 'init', '-q', '-b', 'main');
      git(work, 'init', '-q', '--bare', bare);
      for (const [k, v] of [['http.receivepack', 'true'], ['receive.advertisePushOptions', 'true']]) git(bare, 'config', k, v);
      // GUARDIAN_HTTP n'existe que pour une poussée par le réseau : main y est protégée.
      writeFileSync(`${bare}/hooks/pre-receive`, '#!/bin/sh\n[ -z "$GUARDIAN_HTTP" ] && exit 0\nwhile read -r o n ref; do [ "$ref" != refs/heads/main ] || exit 1; done\ni=0; : > "$GIT_DIR/options"\nwhile [ $i -lt ${GIT_PUSH_OPTION_COUNT:-0} ]; do eval "printf \'%s\\n\' \\"\\$GIT_PUSH_OPTION_$i\\"" >> "$GIT_DIR/options"; i=$((i+1)); done\n', { mode: 0o755 });
      projects.set(id, { id: Number(id), path, bare, requests: [] });
    }
    for (const [name, content] of Object.entries(files)) {
      if (content === null) { git(source, 'rm', '-q', name); continue; }
      mkdirSync(dirname(`${source}/${name}`), { recursive: true });
      writeFileSync(`${source}/${name}`, content);
    }
    git(source, 'add', '-A');
    git(source, 'commit', '-q', '-m', 'SYNTHETIC');
    git(source, 'push', '-q', bare, 'main');
    return git(source, 'rev-parse', 'HEAD');
  };
  /** Ce que ferait une personne dans GitLab : fusionner la demande. */
  const merge = async (id, number) => {
    const project = projects.get(id);
    const source = `${work}/source/${id}`;
    const request = project.requests[number - 1];
    git(source, 'fetch', '-q', project.bare, request.source_branch);
    git(source, 'merge', '-q', '--no-ff', '-m', 'SYNTHETIC fusion', 'FETCH_HEAD');
    git(source, 'push', '-q', project.bare, 'main');
    return Object.assign(request, { state: 'merged', merge_commit_sha: git(source, 'rev-parse', 'HEAD'), merged_at: new Date().toISOString() }).merge_commit_sha;
  };
  /** Vue directe sur l'hôte, pour vérifier ce qui a été écrit sans passer par AppGuardian. */
  const inspect = async (id) => { const p = projects.get(id); return { refs: refs(p), requests: p.requests }; };
  const changed = async (id, from, to) => git(projects.get(id).bare, 'diff', '--name-only', from, to).split('\n');
  return { commit, merge, inspect, changed, key: (id) => id, path: (id) => projects.get(id).path, remote: (id) => projects.get(id).bare, name: 'API GitLab simulée, vrai serveur Git', seen, ca: `${work}/ca.pem`, close: () => { server.closeAllConnections(); server.close(); } };
}
