// Retire $id/$schema du bundle (sinon les $ref internes se résolvent contre un autre document)
// et recopie les JSON Schema embarqués par l'agent Go.
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
const strip = (v) => {
  if (Array.isArray(v)) return v.map(strip);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).filter(([k, x]) => !(['$id', '$schema'].includes(k) && typeof x === 'string')).map(([k, x]) => [k, strip(x)]));
  return v;
};
const raw = new URL('../dist/openapi.raw.json', import.meta.url);
writeFileSync(new URL('../dist/openapi.json', import.meta.url), JSON.stringify(strip(JSON.parse(readFileSync(raw))), null, 1) + '\n');
rmSync(raw);
const target = new URL('../../agent/internal/contracts/schemas/', import.meta.url);
rmSync(target, { recursive: true, force: true });
cpSync(new URL('../schemas/', import.meta.url), target, { recursive: true });
