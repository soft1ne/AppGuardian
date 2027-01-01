// Le verdict est calculé ici, jamais par l'exécuteur. Mêmes règles pour les deux modes. Une absence de preuve n'est jamais un succès.
import { readFileSync } from 'node:fs';
const read = (f) => { try { return JSON.parse(readFileSync(f)); } catch { return null; } };
const [request, base, candidate] = process.argv.slice(2).map(read);
const end = (verdict, why) => { console.log(JSON.stringify({ verdict, motif: why, mode: candidate?.executeur?.mode, niveau: candidate?.executeur?.niveau }, null, 1)); process.exit(verdict === 'VÉRIFIÉ' ? 0 : 1); };
for (const [name, e, want] of [['base', base, request.base], ['candidat', candidate, request.candidat]]) {
  if (!e) end('INCONNU', `aucune preuve pour ${name}`);
  if (e.sujet.commit !== want.commit || e.sujet.verrou !== want.verrou) end('REFUSÉ', `preuve d'un autre contenu que ${name}`);
  if (e.suite !== request.suite) end('REFUSÉ', `${name} : parcours différents de ceux validés`);
  if (e.demande !== request.id) end('REFUSÉ', `${name} : preuve d'une autre demande`);
  if (e.construction !== 'réussie') end(name === 'base' ? 'INCONNU' : 'RÉGRESSION', `${name} : construction en échec`);
}
const critical = base.parcours.filter((p) => p.critique);
if (critical.length === 0) end('INCONNU', 'aucun parcours critique validé : preuve insuffisante');
const broken = critical.filter((p) => p.statut !== 'réussi');
if (broken.length) end('INCONNU', `déjà en échec avant le correctif : ${broken.map((p) => p.id)}`);
const after = new Map(candidate.parcours.map((p) => [p.id, p]));
const lost = critical.filter((p) => after.get(p.id)?.statut !== 'réussi');
if (lost.length) end('RÉGRESSION', lost.map((p) => `${p.phrase} → ${after.get(p.id)?.detail ?? 'non joué'}`).join(' | '));
end('VÉRIFIÉ', `${critical.length} parcours critique(s) identiques avant et après`);
