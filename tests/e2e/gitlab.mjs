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

export async function startGitLab({ work, host, port, address, token }) {
  mkdirSync(work, { recursive: true });
  run('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=SYNTHETIC AC', '-addext', `subjectAltName=DNS:${host}`, '-keyout', `${work}/key.pem`, '-out', `${work}/ca.pem`]);
  const projects = new Map(); // id → { path, bare, source }
  const seen = { api: 0, git: 0, refused: 0 };
  const backend = `${run('git', ['--exec-path'])}/git-http-backend`;
  const find = (key) => projects.get(key) ?? [...projects.values()].find((p) => p.path === decodeURIComponent(key));

  const api = (req, res, path) => {
    const json = (status, body) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.headers['private-token'] !== token) { seen.refused++; return json(401, { message: '401 Unauthorized' }); }
    seen.api++;
    if (path === 'version') return json(200, { version: '18.7.0-SYNTHETIC' });
    if (path === 'personal_access_tokens/self') return json(200, { scopes: ['read_api', 'read_repository'], expires_at: '2027-06-01' });
    const [, key, branch] = path.match(/^projects\/([^/]+)(?:\/repository\/branches\/(.+))?$/) ?? [];
    const project = key && find(key);
    if (!project) return json(404, { message: '404 Not Found' });
    if (branch) return json(200, { commit: { id: git(project.bare, 'rev-parse', `refs/heads/${decodeURIComponent(branch)}`) } });
    return json(200, { id: project.id, path_with_namespace: project.path, default_branch: 'main' });
  };
  const smart = (req, res, url) => {
    const [user, password] = Buffer.from((req.headers.authorization ?? '').replace(/^Basic /, ''), 'base64').toString().split(':');
    if (user !== 'oauth2' || password !== token) { seen.refused++; res.writeHead(401, { 'WWW-Authenticate': 'Basic' }); return res.end(); }
    seen.git++;
    const cgi = spawn(backend, [], { env: { ...gitEnv, GIT_PROJECT_ROOT: `${work}/bare`, GIT_HTTP_EXPORT_ALL: '1', GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'safe.directory', GIT_CONFIG_VALUE_0: '*', REQUEST_METHOD: req.method, PATH_INFO: decodeURIComponent(url.pathname), QUERY_STRING: url.search.slice(1), CONTENT_TYPE: req.headers['content-type'] ?? '', HTTP_CONTENT_ENCODING: req.headers['content-encoding'] ?? '', GIT_PROTOCOL: req.headers['git-protocol'] ?? '', REMOTE_ADDR: '127.0.0.1', ...(req.headers['content-length'] ? { CONTENT_LENGTH: req.headers['content-length'] } : {}) } });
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
  };
  const server = createServer({ key: readFileSync(`${work}/key.pem`), cert: readFileSync(`${work}/ca.pem`) }, (req, res) => {
    const url = new URL(req.url, `https://${host}`);
    if (url.pathname.startsWith('/api/v4/')) api(req, res, req.url.slice('/api/v4/'.length).split('?')[0]); else smart(req, res, url);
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
      projects.set(id, { id: Number(id), path, bare });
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
  return { commit, seen, ca: `${work}/ca.pem`, close: () => { server.closeAllConnections(); server.close(); } };
}
