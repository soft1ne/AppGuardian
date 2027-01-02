/** Contrôles d'accessibilité élémentaires, sans dépendance : chaque élément utile a un nom, les titres ne sautent pas de niveau. Ce n'est pas un audit. */
export const a11y = (page) => page.evaluate(() => {
  const named = (e) => (e.getAttribute('aria-label') ?? e.textContent ?? '').trim() !== '' || e.getAttribute('aria-labelledby');
  const found = [...document.querySelectorAll('button, a[href], [role=button]')].filter((e) => !named(e)).map((e) => `sans nom : ${e.outerHTML.slice(0, 120)}`);
  if (document.querySelectorAll('h1').length !== 1) found.push('il faut un seul titre de page');
  let level = 1;
  for (const h of document.querySelectorAll('main h1, main h2, main h3')) { const n = Number(h.tagName[1]); if (n > level + 1) found.push(`titre qui saute un niveau : ${h.textContent}`); level = n; }
  for (const t of document.querySelectorAll('table')) if (!t.querySelector('th')) found.push('tableau sans en-tête');
  return found;
});
