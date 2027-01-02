const formatter = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'medium' });
export const dateTime = (value: string | null | undefined): string => (value ? formatter.format(new Date(value)) : '—');

const dayFormatter = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'long', timeZone: 'UTC' });
/** Jour civil sans heure : il ne doit pas changer avec le fuseau du lecteur. */
export const day = (value: string | null | undefined): string => (value ? dayFormatter.format(new Date(`${value}T00:00:00Z`)) : '—');

const sizes = new Intl.NumberFormat('fr-FR', { maximumFractionDigits: 1 });
export const bytes = (value: number): string => (value < 1048576 ? `${sizes.format(value / 1024)} Kio` : `${sizes.format(value / 1048576)} Mio`);

export type Tone = 'positive' | 'negative' | 'warning' | 'info' | 'neutral';
const TONES: Record<string, Tone> = {
  succeeded: 'positive', online: 'positive', failed: 'negative', expired: 'negative', revoked: 'negative', offline: 'warning', retry_wait: 'warning', leased: 'info', running: 'info',
  // « complete » et « verified » qualifient un contrôle technique, jamais l'absence de risque.
  complete: 'positive', verified: 'positive', resolved: 'positive', ingested: 'positive', partial: 'warning', stale: 'warning', open: 'warning', present: 'warning', absent: 'positive', error: 'negative', rejected: 'negative', aborted: 'negative',
  // Corrections : « vérifiée » et « proposée » restent bleues. Le vert est réservé à une version vue en production.
  preparing: 'info', verifying: 'info', approved: 'info', publishing: 'info', published: 'info', merged: 'info', deployed: 'positive', blocked: 'warning', requested: 'info', passed: 'positive', waived: 'warning',
  // Échéances et fins de support : « supported » dit seulement qu'une date future est publiée.
  now: 'negative', soon: 'warning', ended: 'negative', ending: 'warning', supported: 'positive', divergent: 'warning', accepted: 'positive', active: 'positive', ready: 'positive', not_allowed: 'warning', no_agent: 'warning', unsupported: 'warning',
};
/** Tout état non listé (inconnu, non évalué…) est neutre : jamais vert par défaut. */
export const toneOf = (status: string): Tone => TONES[status] ?? 'neutral';
/** Une correction « vérifiée » attend une décision et reste non testée : pas de vert, contrairement à une connexion vérifiée. */
export const correctionState = (status: string): string => (status === 'verified' ? 'verifying' : status);
