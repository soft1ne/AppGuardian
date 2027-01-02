// Demande liée au contenu : commits, verrous et parcours validés. demande.mjs <dépôt> <base> <commit> <suite> <sortie>
import { execFileSync } from 'node:child_process'; import { createHash } from 'node:crypto'; import { readFileSync, writeFileSync } from 'node:fs';
const [repo, base, candidate, suite, out] = process.argv.slice(2); const sha = (b) => createHash('sha256').update(b).digest('hex');
const subject = (c) => ({ commit: c, verrou: sha(execFileSync('git', ['-C', repo, 'show', `${c}:package-lock.json`], { maxBuffer: 1e8 })) });
const r = { schema: 'validation-request.v0', base: subject(base), candidat: subject(candidate), suite: 'sha256:' + sha(readFileSync(suite)) };
writeFileSync(out, JSON.stringify({ id: sha(JSON.stringify(r)).slice(0, 16), ...r }));
