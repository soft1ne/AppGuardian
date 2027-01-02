// Miroir interne de paquets : documents réels servis en TLS, avec deux pannes commandées (version absente, version toute récente).
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:https';

export async function startMirror({ work, files, port }) {
  mkdirSync(work, { recursive: true });
  const made = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=SYNTHETIC miroir', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', `${work}/key.pem`, '-out', `${work}/ca.pem`]);
  if (made.status !== 0) throw new Error(String(made.stderr));
  const state = { absent: new Set(), recent: new Set(), refused: [], served: 0 }; // « npm:lodash@4.17.21 »
  const same = (a, b) => a.replace(/^v/, '') === b;
  const edit = (eco, name, doc) => {
    for (const [set, act] of [[state.absent, 'absent'], [state.recent, 'recent']]) {
      for (const entry of set) {
        const at = entry.lastIndexOf('@');
        if (entry.slice(0, at) !== `${eco}:${name}`) continue;
        const version = entry.slice(at + 1);
        const now = new Date().toISOString();
        if (eco === 'npm') { if (act === 'absent') delete doc.versions[version]; else doc.time[version] = now; continue; }
        // Composer 2 : chaque version ne porte que ses différences avec la précédente. On retire ou modifie sans rompre la chaîne.
        const list = doc.packages[name];
        const i = list.findIndex((v) => same(v.version, version));
        if (i < 0) continue;
        if (act === 'absent') { if (list[i + 1]) list[i + 1] = { ...list[i], ...list[i + 1] }; list.splice(i, 1); } else { if (list[i + 1]) list[i + 1] = { time: list[i].time, ...list[i + 1] }; list[i].time = now; }
      }
    }
    return doc;
  };
  const server = createServer({ key: readFileSync(`${work}/key.pem`), cert: readFileSync(`${work}/ca.pem`) }, (req, res) => {
    const [, eco, name] = decodeURIComponent(req.url).match(/^\/(npm|composer)\/(?:p2\/)?([a-z0-9@/_.-]+?)(?:\.json)?$/) ?? [];
    let raw;
    try { raw = name && !name.includes('..') && readFileSync(`${files}/${eco}/${eco === 'composer' ? `p2/${name}.json` : name}`, 'utf8'); } catch { raw = null; }
    if (!raw) { state.refused.push(req.url); res.writeHead(404); return res.end(); }
    state.served++;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(edit(eco, name, JSON.parse(raw))));
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); });
  return { ...state, state, ca: `${work}/ca.pem`, url: `https://127.0.0.1:${port}`, close: () => { server.closeAllConnections(); server.close(); } };
}
