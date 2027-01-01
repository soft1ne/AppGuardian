const formatter = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'medium' });
export const dateTime = (value: string | null | undefined): string => (value ? formatter.format(new Date(value)) : '—');

const sizes = new Intl.NumberFormat('fr-FR', { maximumFractionDigits: 1 });
export const bytes = (value: number): string => (value < 1048576 ? `${sizes.format(value / 1024)} Kio` : `${sizes.format(value / 1048576)} Mio`);

export type Tone = 'positive' | 'negative' | 'warning' | 'info' | 'neutral';
const TONES: Record<string, Tone> = {
  succeeded: 'positive', online: 'positive', failed: 'negative', expired: 'negative', revoked: 'negative', offline: 'warning', retry_wait: 'warning', leased: 'info', running: 'info',
  // « complete » et « verified » qualifient un contrôle technique, jamais l'absence de risque.
  complete: 'positive', verified: 'positive', resolved: 'positive', ingested: 'positive', partial: 'warning', stale: 'warning', open: 'warning', present: 'warning', absent: 'positive', error: 'negative', rejected: 'negative', aborted: 'negative',
};
/** Tout état non listé (inconnu, non évalué…) est neutre : jamais vert par défaut. */
export const toneOf = (status: string): Tone => TONES[status] ?? 'neutral';
