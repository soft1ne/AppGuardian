// Joue les parcours validés et écrit une preuve. Le même fichier sert au mode délégué et au mode géré.
import { chromium } from 'playwright';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
const [url, suiteFile, out, subject] = process.argv.slice(2);
const raw = readFileSync(suiteFile); const suite = JSON.parse(raw);
const browser = await chromium.launch({ args: ['--no-sandbox'] });
const results = [];
for (const p of suite.filter((x) => x.decision === 'validé')) {
  const page = await (await browser.newContext()).newPage(); page.setDefaultTimeout(4000);
  const faults = [];
  page.on('pageerror', (e) => faults.push(`erreur JavaScript : ${e.message.slice(0, 80)}`));
  page.on('response', (r) => { if (r.status() >= 500) faults.push(`${r.status()} sur ${new URL(r.url()).pathname}`); });
  let detail = null;
  try {
    for (const s of p.etapes) {
      if (s.ouvrir) await page.goto(url + s.ouvrir, { waitUntil: 'networkidle' });
      else if (s.remplir) await page.getByLabel(s.remplir).fill(s.avec);
      else if (s.cliquer) { await page.getByRole('button', { name: s.cliquer }).click(); await page.waitForLoadState('networkidle'); }
      else if (s.voir) await page.getByText(s.voir).first().waitFor().catch(() => { throw new Error(`« ${s.voir} » n'apparaît pas`); });
      else throw new Error('étape inconnue');
    }
  } catch (e) { detail = e.message.split('\n')[0].slice(0, 160); }
  if (faults.length) detail = [detail, ...new Set(faults)].filter(Boolean).join(' ; ');
  results.push({ id: p.id, phrase: p.phrase, critique: p.critique ?? true, statut: detail ? 'échec' : 'réussi', detail });
  await page.close();
}
await browser.close();
writeFileSync(out, JSON.stringify({ schema: 'validation-evidence.v0', sujet: JSON.parse(subject), suite: 'sha256:' + createHash('sha256').update(raw).digest('hex'), construction: 'réussie', parcours: results }, null, 1));
for (const r of results) console.log(r.statut === 'réussi' ? 'OK    ' : 'ÉCHEC ', r.phrase, r.detail ?? '');
