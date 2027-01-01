// Propose des parcours à partir de ce que l'application FAIT. Une proposition n'est pas une attente : un humain décide (strategie-tests.md).
import { chromium } from 'playwright';
import { writeFileSync } from 'node:fs';
const [url, out] = process.argv.slice(2);
const browser = await chromium.launch({ args: ['--no-sandbox'] });
const page = await browser.newPage();
const proposals = [];
const add = (phrase, steps) => proposals.push({ id: `P${proposals.length + 1}`, phrase, etapes: steps, decision: 'à valider' });
await page.goto(url, { waitUntil: 'networkidle' });
const title = (await page.locator('h1').first().textContent())?.trim();
const first = (await page.locator('article h2, li, tbody tr').first().textContent().catch(() => null))?.trim();
add(`La page d'accueil affiche « ${title} »${first ? ` et au moins l'élément « ${first} »` : ''}.`, [{ ouvrir: '/' }, { voir: title }, ...(first ? [{ voir: first }] : [])]);
for (let i = 0; i < await page.locator('form').count(); i++) {
  const form = page.locator('form').nth(i);
  const button = (await form.locator('button').first().textContent()).trim();
  const labels = await form.locator('label').evaluateAll((l) => l.map((x) => x.textContent.trim()));
  const visible = async () => new Set((await page.locator('[role=alert], h2, td, li').allTextContents()).map((s) => s.trim()).filter(Boolean));
  let before = await visible();
  await form.getByRole('button', { name: button }).click(); await page.waitForTimeout(400);
  const message = [...await visible()].filter((x) => !before.has(x));
  if (message.length) add(`Envoyer le formulaire vide avec « ${button} » affiche « ${message[0]} ».`, [{ ouvrir: '/' }, { cliquer: button }, { voir: message[0] }]);
  await page.goto(url, { waitUntil: 'networkidle' }); before = await visible();
  const values = labels.map((l) => [l, `Essai ${l.toLowerCase()} 42`]);
  for (const [l, v] of values) await form.getByLabel(l).fill(v);
  await form.getByRole('button', { name: button }).click(); await page.waitForTimeout(400);
  await page.reload({ waitUntil: 'networkidle' });
  const kept = values.filter(([, v]) => [...before].every((b) => !b.includes(v)));
  const shown = []; for (const [, v] of kept) if (await page.getByText(v).count()) shown.push(v);
  if (shown.length) add(`Remplir ${labels.map((l) => `« ${l} »`).join(' et ')} puis « ${button} » enregistre les valeurs : elles restent visibles après rechargement.`,
    [{ ouvrir: '/' }, ...values.map(([l, v]) => ({ remplir: l, avec: v })), { cliquer: button }, { ouvrir: '/' }, ...shown.map((v) => ({ voir: v }))]);
}
await browser.close();
writeFileSync(out, JSON.stringify(proposals, null, 1));
console.log(proposals.map((p) => `${p.id} ${p.phrase}`).join('\n'));
